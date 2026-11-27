package com.example.signalarchivereader.backup;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Derives the Signal on-device ("local") modern snapshot stream keys from a disposable
 * Account Entropy Pool using the version 1 metadata message; no ACI is needed.
 *
 * <p>Metadata is untrusted input. A decrypted backup id does not authenticate the pool:
 * a wrong pool still yields complete, different stream keys, and only the downstream main
 * file MAC can prove the pool. Metadata itself grants no authentication.
 *
 * <p>Key material lives only until {@link #close()}. Accessors return defensive copies and
 * refuse to run once closed. Caller-owned arrays are never modified.
 */
public final class ModernSnapshotKeys implements AutoCloseable {

    /** Whole metadata message bound, unknown fields included. */
    public static final int MAX_METADATA_BYTES = 65_536;

    private static final int SUPPORTED_VERSION = 1;
    private static final int BACKUP_ID_LENGTH = 16;
    private static final int NONCE_LENGTH = 12;
    private static final int AES_KEY_LENGTH = 32;
    private static final int STREAM_KEY_LENGTH = 64;

    private static final byte[] BACKUP_KEY_INFO = ascii("20240801_SIGNAL_BACKUP_KEY");
    private static final byte[] METADATA_KEY_INFO = ascii("20241011_SIGNAL_LOCAL_BACKUP_METADATA_KEY");
    private static final byte[] STREAM_INFO_PREFIX = ascii("20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:");

    private final byte[] backupId;
    private final byte[] hmacKey;
    private final byte[] aesKey;
    private boolean closed;

    private ModernSnapshotKeys(byte[] backupId, byte[] hmacKey, byte[] aesKey) {
        this.backupId = backupId;
        this.hmacKey = hmacKey;
        this.aesKey = aesKey;
    }

    public static ModernSnapshotKeys derive(byte[] metadata, char[] entropyPool)
            throws IOException, GeneralSecurityException {
        byte[] ikm = null;
        byte[] backupKey = null;
        byte[] metadataKey = null;
        byte[] streamKey = null;
        byte[] id = null;
        ParsedMetadata parsed = null;
        try {
            ikm = readPool(entropyPool);
            parsed = parseMetadata(metadata);

            backupKey = hkdf(ikm, BACKUP_KEY_INFO, AES_KEY_LENGTH);
            metadataKey = hkdf(backupKey, METADATA_KEY_INFO, AES_KEY_LENGTH);
            id = decryptBackupId(metadataKey, parsed.nonce, parsed.encryptedId);

            byte[] info = streamKeyInfo(id);
            try {
                streamKey = hkdf(backupKey, info, STREAM_KEY_LENGTH);
            } finally {
                wipe(info);
            }

            return new ModernSnapshotKeys(
                    id.clone(),
                    Arrays.copyOfRange(streamKey, 0, AES_KEY_LENGTH),
                    Arrays.copyOfRange(streamKey, AES_KEY_LENGTH, STREAM_KEY_LENGTH));
        } finally {
            wipe(ikm);
            wipe(backupKey);
            wipe(metadataKey);
            wipe(streamKey);
            wipe(id);
            if (parsed != null) parsed.wipe();
        }
    }

    /**
     * Builds the version 1 local backup metadata for an already verified 16-byte backup id
     * using a fresh 12-byte SecureRandom nonce, and derives the stream keys for that id.
     *
     * <p>The entropy pool is read through {@link #readPool(char[])} and is not retained.
     * The caller-owned backup id and nonce are never modified.
     */
    public static ExportContext createExport(char[] entropyPool, byte[] backupId)
            throws IOException, GeneralSecurityException {
        byte[] nonce = new byte[NONCE_LENGTH];
        try {
            SecureRandom random = new SecureRandom();
            random.nextBytes(nonce);
            return createExport(entropyPool, backupId, nonce);
        } finally {
            wipe(nonce);
        }
    }

    /** Local backup ID for the verified owner and newly generated export recovery key. */
    public static byte[] backupIdForOwner(char[] entropyPool, java.util.UUID aci)
            throws IOException, GeneralSecurityException {
        byte[] pool = readPool(entropyPool);
        try {
            return LegacyOwnerBinding.deriveBackupId(aci, pool);
        } finally {
            wipe(pool);
        }
    }

    /**
     * Deterministic nonce overload for tests. Package-private so production callers cannot
     * choose the metadata nonce. The supplied nonce is copied and is never retained.
     */
    static ExportContext createExport(char[] entropyPool, byte[] backupId, byte[] nonce)
            throws IOException, GeneralSecurityException {
        byte[] ikm = null;
        byte[] backupKey = null;
        byte[] metadataKey = null;
        byte[] streamKey = null;
        byte[] id = null;
        byte[] nonceCopy = null;
        byte[] encryptedId = null;
        byte[] metadata = null;
        ModernSnapshotKeys keys = null;
        try {
            if (backupId == null || backupId.length != BACKUP_ID_LENGTH) {
                throw new IOException("Invalid backup id");
            }
            if (nonce == null || nonce.length != NONCE_LENGTH) {
                throw new IOException("Invalid nonce");
            }

            id = backupId.clone();
            nonceCopy = nonce.clone();
            ikm = readPool(entropyPool);

            backupKey = hkdf(ikm, BACKUP_KEY_INFO, AES_KEY_LENGTH);
            metadataKey = hkdf(backupKey, METADATA_KEY_INFO, AES_KEY_LENGTH);
            encryptedId = encryptBackupId(metadataKey, nonceCopy, id);
            metadata = encodeMetadata(nonceCopy, encryptedId);

            byte[] info = streamKeyInfo(id);
            try {
                streamKey = hkdf(backupKey, info, STREAM_KEY_LENGTH);
            } finally {
                wipe(info);
            }

            keys = new ModernSnapshotKeys(
                    id.clone(),
                    Arrays.copyOfRange(streamKey, 0, AES_KEY_LENGTH),
                    Arrays.copyOfRange(streamKey, AES_KEY_LENGTH, STREAM_KEY_LENGTH));

            ExportContext result = new ExportContext(metadata, keys);
            metadata = null;
            keys = null;
            return result;
        } finally {
            wipe(ikm);
            wipe(backupKey);
            wipe(metadataKey);
            wipe(streamKey);
            wipe(id);
            wipe(nonceCopy);
            wipe(encryptedId);
            wipe(metadata);
            if (keys != null) keys.close();
        }
    }

    public synchronized byte[] backupId() {
        requireOpen();
        return backupId.clone();
    }

    /** First 32 bytes of the 64-byte stream key. */
    public synchronized byte[] hmacKey() {
        requireOpen();
        return hmacKey.clone();
    }

    /** Second 32 bytes of the 64-byte stream key. */
    public synchronized byte[] aesKey() {
        requireOpen();
        return aesKey.clone();
    }

    @Override
    public synchronized void close() {
        closed = true;
        wipe(backupId);
        wipe(hmacKey);
        wipe(aesKey);
    }

    private void requireOpen() {
        if (closed) throw new IllegalStateException("Keys are closed");
    }

    private static ParsedMetadata parseMetadata(byte[] metadata) throws IOException {
        if (metadata == null) throw new IOException("Missing metadata");
        if (metadata.length > MAX_METADATA_BYTES) throw new IOException("Metadata too large");
        ParsedMetadata parsed = new ParsedMetadata();
        boolean hasVersion = false;
        boolean hasBackupId = false;
        try {
            ProtoReader reader = new ProtoReader(metadata);
            while (reader.hasRemaining()) {
                int tag = reader.nextTag();
                int field = tag >>> 3;
                int wire = tag & 7;
                if (field == 1) {
                    if (wire != 0) throw new IOException("Invalid version wire type");
                    if (hasVersion) throw new IOException("Duplicate version");
                    if (reader.readVarint() != SUPPORTED_VERSION) {
                        throw new IOException("Unsupported metadata version");
                    }
                    hasVersion = true;
                } else if (field == 2) {
                    if (wire != 2) throw new IOException("Invalid backup id wire type");
                    if (hasBackupId) throw new IOException("Duplicate backup id");
                    parseEncryptedId(reader.readMessage(), parsed);
                    hasBackupId = true;
                } else {
                    reader.skip(wire);
                }
            }
        } catch (BackupException e) {
            throw new IOException("Malformed metadata");
        }
        if (!hasVersion) throw new IOException("Missing version");
        if (!hasBackupId) throw new IOException("Missing backup id");
        return parsed;
    }

    private static void parseEncryptedId(ProtoReader nested, ParsedMetadata parsed)
            throws BackupException, IOException {
        while (nested.hasRemaining()) {
            int tag = nested.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            if (field == 1) {
                if (wire != 2) throw new IOException("Invalid nonce wire type");
                if (parsed.nonce != null) throw new IOException("Duplicate nonce");
                byte[] nonce = nested.readBytes();
                if (nonce.length != NONCE_LENGTH) throw new IOException("Invalid nonce length");
                parsed.nonce = nonce;
            } else if (field == 2) {
                if (wire != 2) throw new IOException("Invalid encrypted id wire type");
                if (parsed.encryptedId != null) throw new IOException("Duplicate encrypted id");
                byte[] encrypted = nested.readBytes();
                if (encrypted.length != BACKUP_ID_LENGTH) {
                    throw new IOException("Invalid encrypted id length");
                }
                parsed.encryptedId = encrypted;
            } else {
                nested.skip(wire);
            }
        }
        if (parsed.nonce == null) throw new IOException("Missing nonce");
        if (parsed.encryptedId == null) throw new IOException("Missing encrypted id");
    }

    private static byte[] readPool(char[] entropyPool) throws IOException {
        if (entropyPool == null || entropyPool.length != 64) {
            throw new IOException("Invalid account entropy pool");
        }
        byte[] out = new byte[entropyPool.length];
        for (int i = 0; i < entropyPool.length; i++) {
            char c = entropyPool[i];
            boolean allowed = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z');
            if (!allowed) {
                wipe(out);
                throw new IOException("Invalid account entropy pool");
            }
            out[i] = (byte) c;
        }
        return out;
    }

    private static byte[] decryptBackupId(byte[] metadataKey, byte[] nonce, byte[] encryptedId)
            throws GeneralSecurityException {
        byte[] counter = new byte[16];
        System.arraycopy(nonce, 0, counter, 0, NONCE_LENGTH);
        try {
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,
                    new SecretKeySpec(metadataKey, "AES"),
                    new IvParameterSpec(counter));
            return cipher.doFinal(encryptedId);
        } finally {
            wipe(counter);
        }
    }

    private static byte[] encryptBackupId(byte[] metadataKey, byte[] nonce, byte[] backupId)
            throws GeneralSecurityException {
        byte[] counter = new byte[16];
        System.arraycopy(nonce, 0, counter, 0, NONCE_LENGTH);
        try {
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(metadataKey, "AES"),
                    new IvParameterSpec(counter));
            return cipher.doFinal(backupId);
        } finally {
            wipe(counter);
        }
    }

    /**
     * Encodes:
     * BackupMetadata.version = 1
     * BackupMetadata.backupId = {
     *   nonce = 12 bytes
     *   encryptedId = 16 bytes
     * }
     *
     * <p>Byte layout:
     * 08 01
     * 12 20
     *   0A 0C <12 nonce bytes>
     *   12 10 <16 ciphertext bytes>
     */
    private static byte[] encodeMetadata(byte[] nonce, byte[] encryptedId) {
        int nestedLength = 2 + NONCE_LENGTH + 2 + BACKUP_ID_LENGTH;
        byte[] metadata = new byte[2 + 2 + nestedLength];
        int offset = 0;

        metadata[offset++] = (byte) ((1 << 3) | 0); // field 1, varint
        metadata[offset++] = (byte) SUPPORTED_VERSION;

        metadata[offset++] = (byte) ((2 << 3) | 2); // field 2, length-delimited
        metadata[offset++] = (byte) nestedLength;

        metadata[offset++] = (byte) ((1 << 3) | 2); // nonce, field 1
        metadata[offset++] = (byte) NONCE_LENGTH;
        System.arraycopy(nonce, 0, metadata, offset, NONCE_LENGTH);
        offset += NONCE_LENGTH;

        metadata[offset++] = (byte) ((2 << 3) | 2); // encrypted id, field 2
        metadata[offset++] = (byte) BACKUP_ID_LENGTH;
        System.arraycopy(encryptedId, 0, metadata, offset, BACKUP_ID_LENGTH);

        return metadata;
    }

    private static byte[] streamKeyInfo(byte[] backupId) {
        byte[] info = new byte[STREAM_INFO_PREFIX.length + backupId.length];
        System.arraycopy(STREAM_INFO_PREFIX, 0, info, 0, STREAM_INFO_PREFIX.length);
        System.arraycopy(backupId, 0, info, STREAM_INFO_PREFIX.length, backupId.length);
        return info;
    }

    /** RFC 5869 HKDF-SHA256 with an absent salt. */
    private static byte[] hkdf(byte[] ikm, byte[] info, int length)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        byte[] output = new byte[length];
        byte[] previous = new byte[0];
        int offset = 0;
        int counter = 1;
        boolean completed = false;
        try {
            while (offset < length) {
                if (counter > 255) throw new GeneralSecurityException("HKDF output too long");
                mac.init(new SecretKeySpec(prk, "HmacSHA256"));
                mac.update(previous);
                mac.update(info);
                mac.update((byte) counter);
                byte[] block = mac.doFinal();
                int count = Math.min(block.length, length - offset);
                System.arraycopy(block, 0, output, offset, count);
                offset += count;
                wipe(previous);
                previous = block;
                counter++;
            }
            completed = true;
        } finally {
            wipe(previous);
            wipe(prk);
            if (!completed) wipe(output);
        }
        return output;
    }

    private static byte[] ascii(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }

    /**
     * Owns the generated export metadata and the derived stream keys for the exported backup id.
     * Metadata and key accessors return defensive copies. Closing wipes the metadata and closes
     * the owned {@link ModernSnapshotKeys}.
     */
    public static final class ExportContext implements AutoCloseable {

        private final byte[] metadata;
        private final ModernSnapshotKeys keys;
        private boolean closed;

        private ExportContext(byte[] metadata, ModernSnapshotKeys keys) {
            this.metadata = metadata;
            this.keys = keys;
        }

        public synchronized byte[] metadata() {
            requireOpen();
            return metadata.clone();
        }

        public synchronized byte[] backupId() {
            requireOpen();
            return keys.backupId();
        }

        public synchronized byte[] hmacKey() {
            requireOpen();
            return keys.hmacKey();
        }

        public synchronized byte[] aesKey() {
            requireOpen();
            return keys.aesKey();
        }

        @Override
        public synchronized void close() {
            if (closed) return;
            closed = true;
            wipe(metadata);
            keys.close();
        }

        private void requireOpen() {
            if (closed) throw new IllegalStateException("Export context is closed");
        }
    }

    private static final class ParsedMetadata {
        byte[] nonce;
        byte[] encryptedId;

        void wipe() {
            wipeStatic(nonce);
            wipeStatic(encryptedId);
        }

        private static void wipeStatic(byte[] value) {
            if (value != null) Arrays.fill(value, (byte) 0);
        }
    }
}
