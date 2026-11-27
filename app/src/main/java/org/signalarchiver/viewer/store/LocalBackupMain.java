package org.signalarchiver.viewer.store;

import com.example.signalarchivereader.backup.ModernSnapshotKeys;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.zip.Deflater;
import java.util.zip.GZIPOutputStream;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** The local archive main stream: IV, AES-CBC ciphertext, and HMAC over both. */
final class LocalBackupMain {
    private static final int BLOCK = 4096;
    // The extra MiB covers the stored DEFLATE framing and final zero padding.
    private static final long MAX_PAYLOAD = 513L << 20;

    @FunctionalInterface
    interface Payload {
        void writeTo(OutputStream stream) throws IOException, GeneralSecurityException;
    }

    private LocalBackupMain() {}

    static void write(Path file, ModernSnapshotKeys.ExportContext keys, Payload payload)
            throws IOException, GeneralSecurityException {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        byte[] aes = null;
        byte[] hmac = null;
        Cipher cipher;
        Mac mac;
        try {
            aes = keys.aesKey();
            hmac = keys.hmacKey();
            cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            mac = Mac.getInstance("HmacSHA256");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aes, "AES"), new IvParameterSpec(iv));
            mac.init(new SecretKeySpec(hmac, "HmacSHA256"));
        } finally {
            if (aes != null) Arrays.fill(aes, (byte) 0);
            if (hmac != null) Arrays.fill(hmac, (byte) 0);
        }
        try (OutputStream fileOut = Files.newOutputStream(file, StandardOpenOption.CREATE_NEW)) {
            fileOut.write(iv);
            mac.update(iv);
            var encrypted = new EncryptedPayload(fileOut, cipher, mac);
            try (var gzip = new UncompressedGzip(encrypted)) {
                payload.writeTo(gzip);
            }
            int padding = (BLOCK - encrypted.bytes % BLOCK) % BLOCK;
            encrypted.write(new byte[padding]);
            encrypted.finish();
        }
    }

    /** Consumes the caller-owned encoded frame and clears it even when the write fails. */
    static void frame(OutputStream sink, byte[] frame) throws IOException {
        try {
            int size = frame.length;
            while ((size & ~0x7f) != 0) {
                sink.write((size & 0x7f) | 0x80);
                size >>>= 7;
            }
            sink.write(size);
            sink.write(frame);
        } finally {
            Arrays.fill(frame, (byte) 0);
        }
    }

    private static final class UncompressedGzip extends GZIPOutputStream {
        UncompressedGzip(OutputStream sink) throws IOException {
            super(sink, 32 * 1024);
            // Stored DEFLATE blocks avoid sharing a compression dictionary across archive fields.
            def.setLevel(Deflater.NO_COMPRESSION);
        }
    }

    // The gzip writer closes this adapter before the local zero-padding and MAC are added.
    private static final class EncryptedPayload extends OutputStream {
        private final OutputStream sink;
        private final Cipher cipher;
        private final Mac mac;
        private int bytes;

        EncryptedPayload(OutputStream sink, Cipher cipher, Mac mac) {
            this.sink = sink;
            this.cipher = cipher;
            this.mac = mac;
        }

        @Override public void write(int value) throws IOException {
            write(new byte[]{(byte) value}, 0, 1);
        }

        @Override public void write(byte[] buffer, int offset, int length) throws IOException {
            if (length > MAX_PAYLOAD - bytes) throw new IOException("Export exceeds the snapshot size limit");
            bytes += length;
            emit(cipher.update(buffer, offset, length));
        }

        void finish() throws IOException, GeneralSecurityException {
            emit(cipher.doFinal());
            sink.write(mac.doFinal());
        }

        private void emit(byte[] value) throws IOException {
            if (value == null || value.length == 0) return;
            mac.update(value);
            sink.write(value);
        }
    }
}
