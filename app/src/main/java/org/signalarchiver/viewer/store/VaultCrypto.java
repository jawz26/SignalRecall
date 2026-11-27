package org.signalarchiver.viewer.store;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.generators.SCrypt;

/** V1 fixes the KDF work factor in code. Untrusted headers cannot select its cost. */
final class VaultCrypto implements AutoCloseable {
    private static final byte[] MAGIC = {'S','A','V',1};
    static final int HEADER_SIZE = 4 + 16 + 12 + 32 + 16;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final byte[] dataKey;
    private final byte[] indexKey;

    private VaultCrypto(byte[] master) throws GeneralSecurityException {
        dataKey = mac(master, ascii("signalarchiver/data/1"));
        indexKey = mac(master, ascii("signalarchiver/index/1"));
    }

    static byte[] createHeader(char[] password) throws GeneralSecurityException, IOException {
        byte[] salt = random(16);
        byte[] master = random(32);
        byte[] wrap = null;
        try {
            wrap = passwordKey(password, salt);
            byte[] prefix = ByteBuffer.allocate(20).put(MAGIC).put(salt).array();
            return ByteBuffer.allocate(HEADER_SIZE).put(prefix).put(seal(wrap, prefix, master)).array();
        } finally {
            Arrays.fill(master, (byte) 0);
            if (wrap != null) Arrays.fill(wrap, (byte) 0);
        }
    }

    static VaultCrypto unlock(byte[] header, char[] password) throws GeneralSecurityException, IOException {
        if (header.length != HEADER_SIZE || !Arrays.equals(MAGIC, Arrays.copyOf(header, 4)))
            throw new IOException("Unrecognized archive header");
        byte[] wrap = passwordKey(password, Arrays.copyOfRange(header, 4, 20));
        byte[] master = null;
        try {
            master = unseal(wrap, Arrays.copyOf(header,20), Arrays.copyOfRange(header,20,header.length));
            return new VaultCrypto(master);
        } finally {
            Arrays.fill(wrap, (byte) 0);
            if (master != null) Arrays.fill(master, (byte) 0);
        }
    }

    private static byte[] passwordKey(char[] password, byte[] salt) throws CharacterCodingException {
        if (password == null || password.length == 0 || password.length > 4096)
            throw new IllegalArgumentException("Enter an archive password of 1 to 4096 characters");
        ByteBuffer bytes = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(password));
        byte[] encoded = new byte[bytes.remaining()];
        bytes.get(encoded);
        try {
            return SCrypt.generate(encoded, salt, 32768, 8, 1, 32);
        } finally {
            Arrays.fill(encoded, (byte) 0);
            if (bytes.hasArray()) Arrays.fill(bytes.array(), (byte) 0);
        }
    }

    private boolean closed;

    synchronized String token(byte[] context) throws GeneralSecurityException {
        checkOpen();
        byte[] digest = mac(indexKey, context);
        char[] result = new char[digest.length * 2];
        String alphabet = "0123456789abcdef";
        for (int i=0; i<digest.length; i++) {
            result[i*2] = alphabet.charAt((digest[i] & 255) >>> 4);
            result[i*2+1] = alphabet.charAt(digest[i] & 15);
        }
        return new String(result);
    }

    synchronized byte[] encrypt(String domain, byte[] plain) throws GeneralSecurityException {
        checkOpen();
        return seal(dataKey, ascii(domain), plain);
    }

    synchronized byte[] decrypt(String domain, byte[] sealed) throws GeneralSecurityException {
        checkOpen();
        return unseal(dataKey, ascii(domain), sealed);
    }

    private static byte[] ascii(String value) { return value.getBytes(StandardCharsets.US_ASCII); }
    private static byte[] random(int size) {
        byte[] bytes = new byte[size];
        RANDOM.nextBytes(bytes);
        return bytes;
    }
    private static byte[] mac(byte[] key, byte[] message) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key,"HmacSHA256"));
        return mac.doFinal(message);
    }
    private static byte[] seal(byte[] key, byte[] aad, byte[] plain) throws GeneralSecurityException {
        byte[] iv = random(12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));
        cipher.updateAAD(aad);
        byte[] result = cipher.doFinal(plain);
        return ByteBuffer.allocate(iv.length+result.length).put(iv).put(result).array();
    }
    private static byte[] unseal(byte[] key, byte[] aad, byte[] sealed) throws GeneralSecurityException {
        if (sealed == null || sealed.length < 28) throw new GeneralSecurityException("Truncated encrypted record");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,sealed,0,12));
        cipher.updateAAD(aad);
        return cipher.doFinal(sealed,12,sealed.length-12);
    }

    private void checkOpen() throws GeneralSecurityException {
        if (closed) throw new GeneralSecurityException("Archive key is closed");
    }

    @Override public synchronized void close() {
        closed = true;
        Arrays.fill(dataKey, (byte) 0);
        Arrays.fill(indexKey, (byte) 0);
    }
}
