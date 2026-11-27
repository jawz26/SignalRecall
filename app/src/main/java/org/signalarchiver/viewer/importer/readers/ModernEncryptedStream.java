package org.signalarchiver.viewer.importer.readers;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/** Bounded raw decoder for the local/linking modern backup stream. No protobuf parsing, no sink commit. */
public final class ModernEncryptedStream implements AutoCloseable {
    public static final int IV_LEN = 16, MAC_LEN = 32, CHUNK = 8192;
    public static final int MAX_FRAME = 25 * 1024 * 1024, MAX_PADDING = 1 << 20;
    public static final long MAX_CIPHERTEXT = 1L << 31, MAX_DECOMPRESSED = 1L << 31;
    /** EncryptedBackupWriter.MAGIC_NUMBER: "SBACKUP" UTF-8 + 0x01 (8 bytes); cloud FS only. */
    private static final byte[] FS_MAGIC = {'S', 'B', 'A', 'C', 'K', 'U', 'P', 1};

    public enum Reason { TRUNCATED, MAC_MISMATCH, WRONG_KEY, UNSUPPORTED_CLOUD_FORMAT, LIMIT,
        TRAILING_BYTES, EXTRA_BYTES, PROTOCOL, IO, CLOSED, CONSUMER }

    public static final class StreamException extends Exception {
        public final Reason reason;
        public StreamException(Reason r, String m) { super(m); reason = r; }
        public StreamException(Reason r, String m, Throwable t) { super(m, t); reason = r; }
    }
    public interface Consumer {
        void onBackupInfo(byte[] raw) throws StreamException;
        void onFrame(byte[] raw) throws StreamException;
    }
    static final class Bad extends IOException {
        final Reason r;
        Bad(Reason r, String m) { super(m); this.r = r; }
    }
    private final Path spool;
    private final String sourceSha256;
    private final byte[] aesKey, macKey;
    private final long cipherLen, decompressionLimit;
    private boolean complete, closed, consumed;

    private ModernEncryptedStream(Path spool, byte[] aes, byte[] mac, long ct, long limit, String sha) {
        this.spool = spool; aesKey = aes; macKey = mac; cipherLen = ct; decompressionLimit = limit;
        sourceSha256 = sha;
    }
    /** Opening adapter: the sole difference between the two public entry points is this copy. */
    private interface SourcedCopy {
        void copyInto(Path destination) throws IOException, StreamException;
    }
    public static ModernEncryptedStream open(Path source, Path spoolParent, byte[] aesKey, byte[] macKey)
            throws StreamException {
        return open(source, spoolParent, aesKey, macKey, MAX_DECOMPRESSED);
    }
    /** Lowering-only resource seam: 1..MAX_DECOMPRESSED; no input byte can raise it. */
    public static ModernEncryptedStream open(Path source, Path spoolParent, byte[] aesKey, byte[] macKey,
                                             long decompressionLimit) throws StreamException {
        Objects.requireNonNull(source, "source");
        return open(destination -> {
            try (InputStream in = Files.newInputStream(source); OutputStream out = Files.newOutputStream(destination)) {
                copyBounded(in, out);
            }
        }, spoolParent, aesKey, macKey, decompressionLimit);
    }
    /** Same contract, but the caller-owned provider stream is only read, never closed. */
    public static ModernEncryptedStream open(InputStream source, Path spoolParent, byte[] aesKey, byte[] macKey)
            throws StreamException {
        return open(source, spoolParent, aesKey, macKey, MAX_DECOMPRESSED);
    }
    /** Lowering-only resource seam for a caller-owned source stream; 1..MAX_DECOMPRESSED. */
    public static ModernEncryptedStream open(InputStream source, Path spoolParent, byte[] aesKey, byte[] macKey,
                                             long decompressionLimit) throws StreamException {
        Objects.requireNonNull(source, "source");
        return open(destination -> copyBounded(source, destination), spoolParent, aesKey, macKey, decompressionLimit);
    }
    /** The one secured spool opening: validate, copy once, bound, verify, then hand off ownership. */
    private static ModernEncryptedStream open(SourcedCopy copy, Path spoolParent, byte[] aesKey, byte[] macKey,
                                              long decompressionLimit) throws StreamException {
        Objects.requireNonNull(spoolParent, "spoolParent");
        if (aesKey == null || aesKey.length != 32 || macKey == null || macKey.length != 32)
            throw new StreamException(Reason.WRONG_KEY, "expected 32-byte AES and MAC keys");
        if (decompressionLimit < 1 || decompressionLimit > MAX_DECOMPRESSED)
            throw new StreamException(Reason.LIMIT, "decompression limit");
        if (!Files.isDirectory(spoolParent))
            throw new StreamException(Reason.IO, "spool parent is not a directory");
        byte[] aes = aesKey.clone(), mac = macKey.clone();
        Path spool = null;
        boolean owned = false;
        try {
            spool = Files.createTempFile(spoolParent, "m2a-ct-", ".spool");
            copy.copyInto(spool);
            long size = Files.size(spool);
            if (size < IV_LEN + 16 + MAC_LEN) throw new StreamException(Reason.TRUNCATED, "shorter than one block");
            long ct = size - IV_LEN - MAC_LEN;
            if (ct % 16 != 0) throw new StreamException(Reason.EXTRA_BYTES, "ciphertext not block aligned");
            String sha = verifyMac(spool, size, mac);
            ModernEncryptedStream opened =
                    new ModernEncryptedStream(spool, aes, mac, ct, decompressionLimit, sha);
            owned = true;
            return opened;
        } catch (IOException e) {
            throw new StreamException(Reason.IO, "spool", e);
        } finally {
            if (!owned) {
                wipe(aes); wipe(mac); deleteQuietly(spool);
            }
        }
    }
    /** SHA-256 of the exact authenticated spool bytes: IV || ciphertext || tag. */
    public String authenticatedSourceSha256() {
        if (!complete || closed) throw new IllegalStateException("source digest unavailable");
        return sourceSha256;
    }
    static void copyBounded(Path src, Path dst) throws IOException, StreamException {
        try (InputStream in = Files.newInputStream(src); OutputStream out = Files.newOutputStream(dst)) {
            copyBounded(in, out);
        }
    }
    static void copyBounded(InputStream src, Path dst) throws IOException, StreamException {
        try (OutputStream out = Files.newOutputStream(dst)) {
            copyBounded(src, out);
        }
    }
    private static void copyBounded(InputStream in, OutputStream out) throws IOException, StreamException {
        byte[] pre = new byte[FS_MAGIC.length]; int pn = 0;
        while (pn < pre.length) {
            int r = readOrOneByte(in, pre, pn, pre.length - pn);
            if (r < 0) break;
            pn += r;
        }
        if (pn == pre.length && Arrays.equals(pre, FS_MAGIC))
            throw new StreamException(Reason.UNSUPPORTED_CLOUD_FORMAT, "cloud forward-secrecy header");
        out.write(pre, 0, pn);
        long total = pn; byte[] b = new byte[CHUNK]; int r;
        while ((r = readOrOneByte(in, b, 0, b.length)) >= 0) {
            total += r;
            if (total > MAX_CIPHERTEXT) throw new StreamException(Reason.LIMIT, "ciphertext too large");
            out.write(b, 0, r);
        }
    }
    /** Bounded read with a one-byte fallback when the source reports zero progress. */
    private static int readOrOneByte(InputStream in, byte[] b, int off, int len) throws IOException {
        int r = in.read(b, off, len);
        if (r != 0) return r;
        int one = in.read();
        if (one < 0) return -1;
        b[off] = (byte) one;
        return 1;
    }
    private static String toHex(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0xf];
        }
        return new String(out);
    }
    static String verifyMac(Path spool, long size, byte[] key) throws IOException, StreamException {
        try (InputStream in = Files.newInputStream(spool)) {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            long left = size - MAC_LEN; byte[] b = new byte[CHUNK];
            while (left > 0) {
                int r = in.read(b, 0, (int) Math.min(b.length, left));
                if (r < 0) throw new StreamException(Reason.TRUNCATED, "mac body");
                mac.update(b, 0, r); digest.update(b, 0, r); left -= r;
            }
            byte[] expect = mac.doFinal();
            byte[] actual = readN(in, MAC_LEN);
            digest.update(actual);
            if (!MessageDigest.isEqual(expect, actual)) throw new StreamException(Reason.MAC_MISMATCH, "tag");
            return toHex(digest.digest());
        } catch (GeneralSecurityException e) {
            throw new StreamException(Reason.IO, "hmac init", e);
        }
    }
    public void readAll(Consumer c) throws StreamException {
        if (closed || consumed) throw new StreamException(Reason.CLOSED, "stream closed");
        consumed = true;
        try {
            decode(c);
            complete = true;
        } catch (StreamException e) {
            fail(); throw e;
        } catch (Bad b) {
            fail(); throw new StreamException(b.r, b.getMessage(), b);
        } catch (GeneralSecurityException e) {
            fail(); throw new StreamException(Reason.WRONG_KEY, "cipher init", e);
        } catch (IOException e) {
            fail(); throw new StreamException(Reason.IO, "read", e);
        } catch (RuntimeException e) {
            fail(); throw e;
        }
    }
    private void fail() {
        complete = false;
        wipe(aesKey); wipe(macKey);
        deleteQuietly(spool);
        closed = true;
    }
    private void decode(Consumer c) throws StreamException, GeneralSecurityException, IOException {
        InputStream f = Files.newInputStream(spool);
        Inflate z = null;
        try {
            byte[] iv = readN(f, IV_LEN);
            Cipher ci = Cipher.getInstance("AES/CBC/PKCS5Padding");
            ci.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new IvParameterSpec(iv));
            Src src = new Src(new Cbc(new Bounded(f, cipherLen), ci));
            gzipHeader(src);
            z = new Inflate(src, decompressionLimit);
            int n = readVarint(z);
            if (n < 0) throw new Bad(Reason.TRUNCATED, "missing backup info");
            if (n > MAX_FRAME) throw new Bad(Reason.LIMIT, "backup info too large");
            c.onBackupInfo(readN(z, n));
            while (true) {
                int k = readVarint(z);
                if (k < 0) break;
                if (k > MAX_FRAME) throw new Bad(Reason.LIMIT, "frame too large");
                c.onFrame(readN(z, k));
            }
            z.verifyTail();
        } finally {
            if (z != null) z.end();
            try { f.close(); } catch (IOException ignored) { }
        }
    }
    public boolean authenticatedComplete() { return complete; }
    @Override public void close() {
        if (closed) return;
        closed = true;
        wipe(aesKey); wipe(macKey);
        deleteQuietly(spool);
    }
    static void wipe(byte[] b) { if (b != null) Arrays.fill(b, (byte) 0); }
    static void deleteQuietly(Path p) {
        if (p != null) try { Files.deleteIfExists(p); } catch (IOException ignored) { }
    }
    static byte[] readN(InputStream in, int n) throws IOException {
        byte[] b = new byte[n]; int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r < 0) throw new Bad(Reason.TRUNCATED, "record body");
            off += r;
        }
        return b;
    }
    static int readVarint(InputStream in) throws IOException {
        long v = 0;
        for (int i = 0; i < 5; i++) {
            int b = in.read();
            if (b < 0) { if (i == 0) return -1; throw new Bad(Reason.TRUNCATED, "varint"); }
            v |= (long) (b & 0x7f) << (7 * i);
            if ((b & 0x80) == 0) {
                if (v > Integer.MAX_VALUE) throw new Bad(Reason.LIMIT, "varint");
                return (int) v;
            }
        }
        throw new Bad(Reason.PROTOCOL, "varint longer than 5 bytes");
    }
    /** Parses the gzip header, rejects reserved bits, and verifies FHCRC as little-endian 16-bit. */
    static void gzipHeader(InputStream in) throws IOException {
        CRC32 hc = new CRC32();
        int[] h = new int[10];
        for (int i = 0; i < 10; i++) h[i] = hdrByte(in, hc);
        if (h[0] != 0x1f || h[1] != 0x8b || h[2] != 8) throw new Bad(Reason.PROTOCOL, "gzip magic");
        int flg = h[3];
        if ((flg & 0xe0) != 0) throw new Bad(Reason.PROTOCOL, "gzip reserved flag bits");
        if ((flg & 4) != 0) {
            int n = hdrByte(in, hc) | (hdrByte(in, hc) << 8);
            for (int i = 0; i < n; i++) hdrByte(in, hc);
        }
        if ((flg & 8) != 0) skipZ(in, hc);
        if ((flg & 16) != 0) skipZ(in, hc);
        if ((flg & 2) != 0) {
            byte[] c = readN(in, 2);
            int stored = (c[0] & 255) | ((c[1] & 255) << 8);
            if (stored != (int) (hc.getValue() & 65535)) throw new Bad(Reason.PROTOCOL, "gzip FHCRC");
        }
    }
    static int hdrByte(InputStream in, CRC32 hc) throws IOException {
        int b = in.read();
        if (b < 0) throw new Bad(Reason.TRUNCATED, "gzip header");
        hc.update(b);
        return b;
    }
    static void skipZ(InputStream in, CRC32 hc) throws IOException {
        for (int i = 0; i < 4096; i++) if (hdrByte(in, hc) == 0) return;
        throw new Bad(Reason.PROTOCOL, "gzip header string");
    }
    private static final class Bounded extends InputStream {
        private final InputStream in; private long left;
        Bounded(InputStream in, long left) { this.in = in; this.left = left; }
        public int read() throws IOException {
            byte[] b = new byte[1]; int n = read(b, 0, 1); return n < 0 ? -1 : (b[0] & 0xff);
        }
        public int read(byte[] d, int o, int n) throws IOException {
            if (left <= 0) return -1;
            int r = in.read(d, o, (int) Math.min(n, left));
            if (r > 0) left -= r;
            if (r < 0) throw new Bad(Reason.TRUNCATED, "ciphertext shorter than declared");
            return r;
        }
    }
    /** CBC stream that withholds the final block so PKCS5 unpadding is verified exactly once. */
    private static final class Cbc extends InputStream {
        private final InputStream src; private final Cipher c;
        private final byte[] buf = new byte[CHUNK + 32], out = new byte[CHUNK + 32];
        private int inLen, pos, len; private boolean eof, done;
        Cbc(InputStream s, Cipher c) { src = s; this.c = c; }
        public int read() throws IOException {
            byte[] b = new byte[1]; int n = read(b, 0, 1); return n < 0 ? -1 : (b[0] & 0xff);
        }
        public int read(byte[] d, int o, int n) throws IOException {
            while (pos >= len) {
                if (done) return -1;
                if (!eof) {
                    int r = src.read(buf, inLen, CHUNK);
                    if (r < 0) eof = true; else inLen += r;
                }
                int proc;
                if (eof) {
                    if (inLen % 16 != 0) throw new Bad(Reason.TRUNCATED, "cipher block");
                    proc = inLen;
                } else {
                    int keep = 16 + (inLen % 16);
                    if (inLen <= keep) continue;
                    proc = inLen - keep;
                }
                byte[] p;
                try { p = eof ? c.doFinal(buf, 0, proc) : c.update(buf, 0, proc); }
                catch (GeneralSecurityException e) { throw new Bad(Reason.WRONG_KEY, "decrypt or unpad"); }
                if (p == null) p = new byte[0];
                System.arraycopy(p, 0, out, 0, p.length);
                System.arraycopy(buf, proc, buf, 0, inLen - proc);
                inLen -= proc; pos = 0; len = p.length;
                if (eof) done = true;
            }
            int k = Math.min(n, len - pos);
            System.arraycopy(out, pos, d, o, k);
            pos += k;
            return k;
        }
    }
    /** One-shot pushback so the 8-byte gzip trailer can be read after the deflate stream ends. */
    private static final class Src extends InputStream {
        private final InputStream in; private byte[] push; private int pp;
        Src(InputStream in) { this.in = in; }
        public int read() throws IOException {
            byte[] b = new byte[1]; int n = read(b, 0, 1); return n < 0 ? -1 : (b[0] & 0xff);
        }
        public int read(byte[] d, int o, int n) throws IOException {
            if (push != null && pp < push.length) {
                int k = Math.min(n, push.length - pp);
                System.arraycopy(push, pp, d, o, k);
                pp += k;
                return k;
            }
            return in.read(d, o, n);
        }
        void unread(byte[] b, int off, int n) { push = Arrays.copyOfRange(b, off, off + n); pp = 0; }
    }
    private static final class Inflate extends InputStream {
        private final Src src; private final Inflater inf = new Inflater(true);
        private final byte[] buf = new byte[CHUNK];
        private final CRC32 crc = new CRC32(); private final long limit;
        private int lastLen; private boolean fin; private long total;
        Inflate(Src s, long limit) { src = s; this.limit = limit; }
        public int read() throws IOException {
            byte[] b = new byte[1]; int n = read(b, 0, 1); return n < 0 ? -1 : (b[0] & 0xff);
        }
        public int read(byte[] d, int o, int n) throws IOException {
            while (true) {
                int k;
                try { k = inf.inflate(d, o, n); }
                catch (DataFormatException e) { throw new Bad(Reason.PROTOCOL, "deflate"); }
                if (k > 0) {
                    total += k;
                    if (total > limit) throw new Bad(Reason.LIMIT, "decompressed total");
                    crc.update(d, o, k);
                    return k;
                }
                if (inf.finished()) { fin = true; return -1; }
                if (inf.needsInput()) {
                    int r = src.read(buf);
                    if (r < 0) throw new Bad(Reason.TRUNCATED, "deflate truncated");
                    inf.setInput(buf, 0, r); lastLen = r;
                } else if (inf.needsDictionary()) {
                    throw new Bad(Reason.PROTOCOL, "dictionary");
                }
            }
        }
        /** Requires finished deflate, verifies CRC32+ISIZE, then allows only zero padding. */
        void verifyTail() throws IOException {
            if (!fin) throw new Bad(Reason.TRUNCATED, "deflate not finished");
            int rem = inf.getRemaining();
            if (rem > 0) src.unread(buf, lastLen - rem, rem);
            byte[] t8 = readN(src, 8);
            long wc = (t8[0] & 0xffL) | (t8[1] & 0xffL) << 8 | (t8[2] & 0xffL) << 16 | (t8[3] & 0xffL) << 24;
            long ws = (t8[4] & 0xffL) | (t8[5] & 0xffL) << 8 | (t8[6] & 0xffL) << 16 | (t8[7] & 0xffL) << 24;
            if (wc != (crc.getValue() & 0xffffffffL)) throw new Bad(Reason.PROTOCOL, "gzip CRC32 mismatch");
            if (ws != (total & 0xffffffffL)) throw new Bad(Reason.PROTOCOL, "gzip ISIZE mismatch");
            long zeros = 0; byte[] t = new byte[CHUNK]; int r;
            while ((r = src.read(t)) >= 0) {
                for (int i = 0; i < r; i++) if (t[i] != 0) throw new Bad(Reason.TRAILING_BYTES, "after gzip member");
                zeros += r;
                if (zeros > MAX_PADDING) throw new Bad(Reason.LIMIT, "zero padding");
            }
        }
        void end() { inf.end(); }
    }
}
