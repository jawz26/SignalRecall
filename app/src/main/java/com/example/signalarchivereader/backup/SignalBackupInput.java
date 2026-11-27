package com.example.signalarchivereader.backup;

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Streaming reader for Signal Android's legacy, single-file backup format. */
final class SignalBackupInput implements Closeable {
    static final int MAC_LENGTH = 10;
    private static final int MAX_HEADER_LENGTH = 1024 * 1024;
    private static final int MAX_FRAME_LENGTH = 4 * 1024 * 1024;

    private final InputStream input;
    private final Cipher cipher;
    private final Mac mac;
    private final byte[] cipherKey;
    private final byte[] macKey;
    private final byte[] iv;
    private final int formatVersion;
    private int counter;
    private long bytesRead;
    private boolean closed;

    SignalBackupInput(InputStream input, String passphrase) throws IOException {
        this(input, passphrase, PassphraseMode.LEGACY_30_DIGIT);
    }

    SignalBackupInput(InputStream input, String passphrase, PassphraseMode passphraseMode)
            throws IOException {
        this.input = input;
        try {
            byte[] headerLengthBytes = readExact(4);
            int headerLength = toInt(headerLengthBytes);
            if (headerLength <= 0 || headerLength > MAX_HEADER_LENGTH) {
                throw new BackupException("This is not a supported Signal backup (invalid header)");
            }
            BackupFrame headerFrame = BackupFrame.decode(readExact(headerLength));
            if (headerFrame.kind != BackupFrame.Kind.HEADER || headerFrame.header == null) {
                throw new BackupException("Backup does not start with a Signal header");
            }
            BackupFrame.Header header = headerFrame.header;
            if (header.iv == null || header.iv.length != 16) {
                throw new BackupException("Backup header has an invalid IV");
            }
            if (header.salt != null && header.salt.length > 1024) {
                throw new BackupException("Backup header has an invalid salt");
            }
            if (header.version < 0 || header.version > 1) {
                throw new BackupException("Unsupported backup framing version: " + header.version);
            }
            this.formatVersion = header.version;
            this.iv = header.iv.clone();
            this.counter = toInt(this.iv);

            String normalized = BackupCrypto.normalizePassphrase(passphrase, passphraseMode);
            byte[][] keys = BackupCrypto.deriveKeys(normalized, header.salt);
            this.cipherKey = keys[0];
            this.macKey = keys[1];
            this.cipher = Cipher.getInstance("AES/CTR/NoPadding");
            this.mac = Mac.getInstance("HmacSHA256");
            this.mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        } catch (BackupException e) {
            throw e;
        } catch (GeneralSecurityException e) {
            throw new BackupException("Required cryptography is unavailable", e);
        }
    }

    int getFormatVersion() {
        return formatVersion;
    }

    long getBytesRead() {
        return bytesRead;
    }

    BackupFrame readFrame() throws IOException {
        return readFrame(false);
    }

    BackupFrame readFrame(boolean capturePool) throws IOException {
        ensureOpen();
        try {
            byte[] storedLength = readExact(4);
            setCounterAndInitCipher(Cipher.DECRYPT_MODE);

            byte[] lengthBytes;
            if (formatVersion >= 1) {
                mac.update(storedLength);
                lengthBytes = cipher.update(storedLength);
                if (lengthBytes == null || lengthBytes.length != 4) {
                    throw new BackupException("Could not decode encrypted frame length");
                }
            } else {
                lengthBytes = storedLength;
            }

            int frameLength = toInt(lengthBytes);
            if (frameLength <= MAC_LENGTH || frameLength > MAX_FRAME_LENGTH) {
                throw new BackupException("Incorrect passphrase or invalid backup frame");
            }

            byte[] encryptedAndMac = readExact(frameLength);
            int encryptedLength = frameLength - MAC_LENGTH;
            mac.update(encryptedAndMac, 0, encryptedLength);
            byte[] expectedMac = Arrays.copyOf(mac.doFinal(), MAC_LENGTH);
            byte[] actualMac = Arrays.copyOfRange(encryptedAndMac, encryptedLength, frameLength);
            boolean valid = MessageDigest.isEqual(expectedMac, actualMac);
            Arrays.fill(expectedMac, (byte) 0);
            Arrays.fill(actualMac, (byte) 0);
            if (!valid) {
                throw new BackupException("Incorrect passphrase or damaged backup (authentication failed)");
            }

            byte[] plaintext = cipher.doFinal(encryptedAndMac, 0, encryptedLength);
            Arrays.fill(encryptedAndMac, (byte) 0);
            try {
                return BackupFrame.decode(plaintext, capturePool);
            } finally {
                Arrays.fill(plaintext, (byte) 0);
            }
        } catch (GeneralSecurityException e) {
            throw new BackupException("Could not decrypt backup frame", e);
        }
    }

    void readBinaryTo(OutputStream output, long length) throws IOException {
        ensureOpen();
        if (length < 0 || length > Integer.MAX_VALUE * 8L) {
            throw new BackupException("Attachment is too large for this reader");
        }
        try {
            setCounterAndInitCipher(Cipher.DECRYPT_MODE);
            mac.update(iv);
            byte[] buffer = new byte[64 * 1024];
            long remaining = length;
            while (remaining > 0) {
                int chunk = (int) Math.min(buffer.length, remaining);
                readFully(buffer, 0, chunk);
                mac.update(buffer, 0, chunk);
                byte[] plaintext = cipher.update(buffer, 0, chunk);
                if (plaintext != null) {
                    try { output.write(plaintext); }
                    finally { Arrays.fill(plaintext, (byte) 0); }
                }
                remaining -= chunk;
            }
            byte[] finalBytes = cipher.doFinal();
            if (finalBytes != null) {
                try { output.write(finalBytes); }
                finally { Arrays.fill(finalBytes, (byte) 0); }
            }
            byte[] expectedMac = Arrays.copyOf(mac.doFinal(), MAC_LENGTH);
            byte[] actualMac = readExact(MAC_LENGTH);
            boolean valid = MessageDigest.isEqual(expectedMac, actualMac);
            Arrays.fill(expectedMac, (byte) 0);
            Arrays.fill(actualMac, (byte) 0);
            Arrays.fill(buffer, (byte) 0);
            if (!valid) {
                throw new BackupException("Damaged attachment (authentication failed)");
            }
        } catch (GeneralSecurityException e) {
            throw new BackupException("Could not decrypt attachment", e);
        }
    }

    private void setCounterAndInitCipher(int mode) throws GeneralSecurityException {
        fromInt(iv, counter++);
        cipher.init(mode, new SecretKeySpec(cipherKey, "AES"), new IvParameterSpec(iv));
    }

    private byte[] readExact(int length) throws IOException {
        byte[] result = new byte[length];
        readFully(result, 0, length);
        return result;
    }

    private void readFully(byte[] target, int offset, int length) throws IOException {
        int total = 0;
        while (total < length) {
            int read = input.read(target, offset + total, length - total);
            if (read < 0) throw new EOFException("Backup ended unexpectedly");
            if (read == 0) throw new IOException("Backup stream stopped making progress");
            total += read;
            bytesRead += read;
        }
    }

    private void ensureOpen() throws IOException {
        if (closed) throw new IOException("Backup reader is closed");
    }

    static int toInt(byte[] value) {
        return ((value[0] & 0xff) << 24)
                | ((value[1] & 0xff) << 16)
                | ((value[2] & 0xff) << 8)
                | (value[3] & 0xff);
    }

    static void fromInt(byte[] target, int value) {
        target[0] = (byte) (value >>> 24);
        target[1] = (byte) (value >>> 16);
        target[2] = (byte) (value >>> 8);
        target[3] = (byte) value;
    }

    @Override
    public void close() throws IOException {
        if (closed) return;
        closed = true;
        Arrays.fill(cipherKey, (byte) 0);
        Arrays.fill(macKey, (byte) 0);
        Arrays.fill(iv, (byte) 0);
        input.close();
    }
}
