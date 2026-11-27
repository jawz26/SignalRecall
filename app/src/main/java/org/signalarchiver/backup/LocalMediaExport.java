package org.signalarchiver.backup;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

public final class LocalMediaExport {

    public static final int MAX_PLAINTEXT_SIZE = 8 * 1024 * 1024;

    private static final int LOCAL_KEY_LENGTH = 64;
    private static final int AES_KEY_LENGTH = 32;
    private static final int HMAC_KEY_LENGTH = 32;
    private static final int IV_LENGTH = 16;
    private static final int CHUNK_SIZE = 64 * 1024;
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private LocalMediaExport() {
    }

    public static Result encode(byte[] plaintext) throws IOException, GeneralSecurityException {
        validatePlaintext(plaintext);

        byte[] localKey = new byte[LOCAL_KEY_LENGTH];
        byte[] iv = new byte[IV_LENGTH];
        try {
            SecureRandom random = new SecureRandom();
            random.nextBytes(localKey);
            random.nextBytes(iv);
            return encode(plaintext, localKey, iv);
        } finally {
            wipe(localKey);
            wipe(iv);
        }
    }

    /** Writes the encrypted local media object to a staging stream without retaining its plaintext. */
    public static Streamed write(InputStream source, int length, OutputStream destination,
                                 BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        byte[] key = new byte[LOCAL_KEY_LENGTH];
        byte[] iv = new byte[IV_LENGTH];
        try {
            SecureRandom random = new SecureRandom();
            random.nextBytes(key);
            random.nextBytes(iv);
            return write(source, length, destination, cancelled, key, iv);
        } finally {
            wipe(key);
            wipe(iv);
        }
    }

    static Streamed write(InputStream source, int length, OutputStream destination,
                          BooleanSupplier cancelled, byte[] key, byte[] iv)
            throws IOException, GeneralSecurityException {
        if (length <= 0) throw new IOException("Invalid attachment length");
        validateLocalKey(key);
        validateIv(iv);
        int padding = computePaddedSize(length) - length;
        if (padding < 0) throw new IOException("Invalid attachment padding");
        checkCancelled(cancelled);

        var digest = MessageDigest.getInstance("SHA-256");
        var cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, 0, AES_KEY_LENGTH, "AES"),
                new IvParameterSpec(iv));
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, AES_KEY_LENGTH, HMAC_KEY_LENGTH, "HmacSHA256"));
        mac.update(iv);
        destination.write(iv);

        byte[] buffer = new byte[CHUNK_SIZE];
        byte[] plaintextDigest = null;
        byte[] nameDigest = null;
        byte[] tag = null;
        try {
            int remaining = length;
            while (remaining > 0) {
                checkCancelled(cancelled);
                int size = source.read(buffer, 0, Math.min(remaining, buffer.length));
                if (size <= 0) throw new IOException("Archived attachment ended early");
                digest.update(buffer, 0, size);
                writeCiphertext(cipher.update(buffer, 0, size), mac, destination);
                remaining -= size;
            }
            if (source.read() != -1) throw new IOException("Archived attachment length changed");
            Arrays.fill(buffer, (byte) 0);
            while (padding > 0) {
                checkCancelled(cancelled);
                int size = Math.min(padding, buffer.length);
                writeCiphertext(cipher.update(buffer, 0, size), mac, destination);
                padding -= size;
            }
            checkCancelled(cancelled);
            writeCiphertext(cipher.doFinal(), mac, destination);
            tag = mac.doFinal();
            destination.write(tag);
            plaintextDigest = digest.digest();
            nameDigest = sha256(plaintextDigest, key);
            return new Streamed(key, plaintextDigest, hexLower(nameDigest));
        } finally {
            wipe(buffer);
            wipe(plaintextDigest);
            wipe(nameDigest);
            wipe(tag);
        }
    }

    private static void writeCiphertext(byte[] block, Mac mac, OutputStream destination) throws IOException {
        if (block == null) return;
        try {
            mac.update(block);
            destination.write(block);
        } finally {
            wipe(block);
        }
    }

    private static void checkCancelled(BooleanSupplier cancelled) throws IOException {
        if (cancelled.getAsBoolean()) throw new IOException("Export cancelled");
    }

    static Result encode(byte[] plaintext, byte[] localKey, byte[] iv)
            throws IOException, GeneralSecurityException {
        validatePlaintext(plaintext);
        validateLocalKey(localKey);
        validateIv(iv);

        byte[] key = Arrays.copyOf(localKey, localKey.length);
        byte[] ivCopy = Arrays.copyOf(iv, iv.length);
        byte[] plaintextDigest = null;
        byte[] mediaNameBytes = null;
        byte[] paddedPlaintext = null;
        byte[] ciphertext = null;
        byte[] hmac = null;
        byte[] encryptedBytes = null;

        try {
            plaintextDigest = sha256(plaintext);
            mediaNameBytes = sha256(plaintextDigest, key);
            String mediaName = hexLower(mediaNameBytes);
            String shard = mediaName.substring(0, 2);

            int paddedSize = computePaddedSize(plaintext.length);
            paddedPlaintext = new byte[paddedSize];
            System.arraycopy(plaintext, 0, paddedPlaintext, 0, plaintext.length);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(key, 0, AES_KEY_LENGTH, "AES"),
                    new IvParameterSpec(ivCopy)
            );
            ciphertext = cipher.doFinal(paddedPlaintext);

            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, AES_KEY_LENGTH, HMAC_KEY_LENGTH, "HmacSHA256"));
            mac.update(ivCopy);
            mac.update(ciphertext);
            hmac = mac.doFinal();

            encryptedBytes = new byte[ivCopy.length + ciphertext.length + hmac.length];
            System.arraycopy(ivCopy, 0, encryptedBytes, 0, ivCopy.length);
            System.arraycopy(ciphertext, 0, encryptedBytes, ivCopy.length, ciphertext.length);
            System.arraycopy(hmac, 0, encryptedBytes, ivCopy.length + ciphertext.length, hmac.length);

            return new Result(key, plaintextDigest, encryptedBytes, plaintext.length, mediaName, shard);
        } finally {
            wipe(mediaNameBytes);
            wipe(paddedPlaintext);
            wipe(ciphertext);
            wipe(hmac);
            wipe(encryptedBytes);
            wipe(plaintextDigest);
            wipe(key);
            wipe(ivCopy);
        }
    }

    private static int computePaddedSize(int plaintextLength) throws IOException {
        double padded = Math.max(
                541.0d,
                Math.floor(Math.pow(1.05d, Math.ceil(Math.log((double) plaintextLength) / Math.log(1.05d))))
        );
        if (padded > Integer.MAX_VALUE) {
            throw new IOException("Padded plaintext is too large");
        }
        return (int) padded;
    }

    private static byte[] sha256(byte[]... parts) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (byte[] part : parts) {
            if (part != null) {
                digest.update(part);
            }
        }
        return digest.digest();
    }

    private static String hexLower(byte[] bytes) {
        char[] chars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xFF;
            chars[i * 2] = HEX[value >>> 4];
            chars[i * 2 + 1] = HEX[value & 0x0F];
        }
        return new String(chars);
    }

    private static void validatePlaintext(byte[] plaintext) {
        if (plaintext == null) {
            throw new IllegalArgumentException("plaintext must not be null");
        }
        if (plaintext.length == 0) {
            throw new IllegalArgumentException("plaintext must not be empty");
        }
        if (plaintext.length > MAX_PLAINTEXT_SIZE) {
            throw new IllegalArgumentException("plaintext must not exceed " + MAX_PLAINTEXT_SIZE + " bytes");
        }
    }

    private static void validateLocalKey(byte[] localKey) {
        if (localKey == null || localKey.length != LOCAL_KEY_LENGTH) {
            throw new IllegalArgumentException("localKey must be exactly " + LOCAL_KEY_LENGTH + " bytes");
        }
    }

    private static void validateIv(byte[] iv) {
        if (iv == null || iv.length != IV_LENGTH) {
            throw new IllegalArgumentException("iv must be exactly " + IV_LENGTH + " bytes");
        }
    }

    private static void wipe(byte[] value) {
        if (value != null) {
            Arrays.fill(value, (byte) 0);
        }
    }

    public static final class Streamed implements AutoCloseable {
        private final byte[] localKey;
        private final byte[] plaintextDigest;
        private final String mediaName;
        private boolean closed;

        private Streamed(byte[] localKey, byte[] plaintextDigest, String mediaName) {
            this.localKey = localKey.clone();
            this.plaintextDigest = plaintextDigest.clone();
            this.mediaName = mediaName;
        }

        public String mediaName() { return mediaName; }
        public String shard() { return mediaName.substring(0, 2); }

        public byte[] localKey() {
            if (closed) throw new IllegalStateException("Attachment result is closed");
            return localKey.clone();
        }

        public byte[] plaintextDigest() {
            if (closed) throw new IllegalStateException("Attachment result is closed");
            return plaintextDigest.clone();
        }

        @Override public void close() {
            wipe(localKey);
            wipe(plaintextDigest);
            closed = true;
        }
    }

    public static final class Result implements AutoCloseable {

        private final byte[] localKey;
        private final byte[] plaintextDigest;
        private final byte[] encryptedBytes;
        private final int originalSize;
        private final String mediaName;
        private final String shard;
        private boolean closed;

        private Result(
                byte[] localKey,
                byte[] plaintextDigest,
                byte[] encryptedBytes,
                int originalSize,
                String mediaName,
                String shard
        ) {
            this.localKey = Arrays.copyOf(localKey, localKey.length);
            this.plaintextDigest = Arrays.copyOf(plaintextDigest, plaintextDigest.length);
            this.encryptedBytes = Arrays.copyOf(encryptedBytes, encryptedBytes.length);
            this.originalSize = originalSize;
            this.mediaName = mediaName;
            this.shard = shard;
        }

        public synchronized byte[] getLocalKey() {
            ensureOpen();
            return Arrays.copyOf(localKey, localKey.length);
        }

        public synchronized byte[] localKey() {
            return getLocalKey();
        }

        public synchronized byte[] getPlaintextDigest() {
            ensureOpen();
            return Arrays.copyOf(plaintextDigest, plaintextDigest.length);
        }

        public synchronized byte[] plaintextDigest() {
            return getPlaintextDigest();
        }

        public synchronized byte[] getEncryptedBytes() {
            ensureOpen();
            return Arrays.copyOf(encryptedBytes, encryptedBytes.length);
        }

        public synchronized byte[] encryptedBytes() {
            return getEncryptedBytes();
        }

        public synchronized byte[] getEncryptedMedia() {
            return getEncryptedBytes();
        }

        public synchronized byte[] encryptedMedia() {
            return getEncryptedBytes();
        }

        public synchronized byte[] getEncrypted() {
            return getEncryptedBytes();
        }

        public synchronized int getOriginalSize() {
            ensureOpen();
            return originalSize;
        }

        public synchronized int originalSize() {
            return getOriginalSize();
        }

        public synchronized String getMediaName() {
            ensureOpen();
            return mediaName;
        }

        public synchronized String mediaName() {
            return getMediaName();
        }

        public synchronized String getShard() {
            ensureOpen();
            return shard;
        }

        public synchronized String shard() {
            return getShard();
        }

        @Override
        public synchronized void close() {
            if (closed) {
                return;
            }
            wipe(localKey);
            wipe(plaintextDigest);
            wipe(encryptedBytes);
            closed = true;
        }

        @Override
        public synchronized String toString() {
            return "LocalMediaExport.Result{closed=" + closed + ", originalSize=" + originalSize + "}";
        }

        private void ensureOpen() {
            if (closed) {
                throw new IllegalStateException("Result is closed");
            }
        }
    }
}
