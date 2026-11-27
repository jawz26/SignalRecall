package org.signalarchiver.viewer.importer.readers;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

/** Copies Signal-local media into the caller's uncommitted encrypted vault transaction. */
final class ModernMediaStream {
    static final int MAX_SIZE = 512 << 20;
    private static final int BLOCK = 16;
    private static final int TAG = 32;
    private ModernMediaStream() {}

    static void copy(InputStream input, OutputStream pending, byte[] key, byte[] hash, int length,
                     BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        if (key.length != 64 || hash.length != 32 || length <= 0 || length > MAX_SIZE) {
            throw new IOException("Invalid local media locator");
        }
        long padded = Math.max(541L, (long) Math.floor(
                Math.pow(1.05, Math.ceil(Math.log(length) / Math.log(1.05)))));
        int padding = BLOCK - (int) (padded % BLOCK);
        long cipherLength = padded + padding;
        byte[] iv = new byte[BLOCK];
        byte[] encoded = new byte[64 * 1024];
        byte[] plain = new byte[encoded.length + BLOCK];
        byte[] tag = new byte[TAG];
        byte[] actualTag = null, actualHash = null;
        try {
            read(input, iv, iv.length, cancelled);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, 32, 32, "HmacSHA256"));
            mac.update(iv);
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, 0, 32, "AES"), new IvParameterSpec(iv));
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            long produced = 0;
            for (long remain = cipherLength; remain > 0; ) {
                int count = (int) Math.min(encoded.length, remain);
                read(input, encoded, count, cancelled);
                mac.update(encoded, 0, count);
                int decoded = cipher.update(encoded, 0, count, plain, 0);
                consume(plain, decoded, produced, length, padded, padding, digest, pending);
                produced += decoded;
                remain -= count;
            }
            int tail = cipher.doFinal(plain, 0);
            consume(plain, tail, produced, length, padded, padding, digest, pending);
            if (produced + tail != cipherLength) throw new IOException("Media size mismatch");
            read(input, tag, TAG, cancelled);
            if (input.read() != -1) throw new IOException("Unexpected bytes after media");
            actualTag = mac.doFinal();
            actualHash = digest.digest();
            if (!MessageDigest.isEqual(actualTag, tag) || !MessageDigest.isEqual(actualHash, hash)) {
                throw new IOException("Local media authentication failed");
            }
        } finally {
            Arrays.fill(encoded, (byte) 0);
            Arrays.fill(plain, (byte) 0);
            Arrays.fill(tag, (byte) 0);
            Arrays.fill(iv, (byte) 0);
            if (actualTag != null) Arrays.fill(actualTag, (byte) 0);
            if (actualHash != null) Arrays.fill(actualHash, (byte) 0);
        }
    }

    private static void consume(byte[] plain, int count, long offset, int length, long padded, int padding,
                                MessageDigest hash, OutputStream pending) throws IOException {
        int body = (int) Math.max(0L, Math.min(count, length - offset));
        if (body > 0) {
            hash.update(plain, 0, body);
            pending.write(plain, 0, body);
        }
        for (int i = body; i < count; i++) {
            byte expected = (byte) (offset + i < padded ? 0 : padding);
            if (plain[i] != expected) throw new IOException("Invalid media padding");
        }
    }

    private static void read(InputStream input, byte[] output, int length, BooleanSupplier cancelled)
            throws IOException {
        int offset = 0;
        while (offset < length) {
            if (cancelled != null && cancelled.getAsBoolean()) throw new IOException("Import cancelled");
            int count = input.read(output, offset, length - offset);
            if (count < 0) throw new IOException("Media ended early");
            if (count == 0) {
                int next = input.read();
                if (next < 0) throw new IOException("Media ended early");
                output[offset++] = (byte) next;
            } else {
                offset += count;
            }
        }
    }
}
