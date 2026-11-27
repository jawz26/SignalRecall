package com.example.signalarchivereader.backup;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class BackupCrypto {
    private static final int DIGEST_ROUNDS = 250_000;

    private BackupCrypto() {}

    static String normalizePassphrase(String passphrase) throws BackupException {
        return PassphraseMode.LEGACY_30_DIGIT.validateAndNormalize(passphrase);
    }

    static String normalizePassphrase(String passphrase, PassphraseMode mode) throws BackupException {
        if (mode == null) throw new BackupException("Choose a passphrase type");
        return mode.validateAndNormalize(passphrase);
    }

    static byte[][] deriveKeys(String normalizedPassphrase, byte[] salt) throws BackupException {
        byte[] input = normalizedPassphrase.getBytes(StandardCharsets.UTF_8);
        byte[] backupKey = null;
        byte[] derived = null;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-512");
            byte[] hash = input.clone();
            if (salt != null) digest.update(salt);
            for (int i = 0; i < DIGEST_ROUNDS; i++) {
                digest.update(hash);
                if (hash != input) Arrays.fill(hash, (byte) 0);
                hash = digest.digest(input);
            }
            backupKey = Arrays.copyOf(hash, 32);
            Arrays.fill(hash, (byte) 0);
            derived = hkdfSha256(backupKey, "Backup Export".getBytes(StandardCharsets.US_ASCII), 64);
            return new byte[][] {
                    Arrays.copyOfRange(derived, 0, 32),
                    Arrays.copyOfRange(derived, 32, 64)
            };
        } catch (GeneralSecurityException e) {
            throw new BackupException("Required cryptography is unavailable", e);
        } finally {
            Arrays.fill(input, (byte) 0);
            if (backupKey != null) Arrays.fill(backupKey, (byte) 0);
            if (derived != null) Arrays.fill(derived, (byte) 0);
        }
    }

    private static byte[] hkdfSha256(byte[] inputKey, byte[] info, int length)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        byte[] zeroSalt = new byte[mac.getMacLength()];
        mac.init(new SecretKeySpec(zeroSalt, "HmacSHA256"));
        byte[] pseudoRandomKey = mac.doFinal(inputKey);
        byte[] result = new byte[length];
        byte[] previous = new byte[0];
        int written = 0;
        int counter = 1;
        while (written < length) {
            mac.init(new SecretKeySpec(pseudoRandomKey, "HmacSHA256"));
            mac.update(previous);
            mac.update(info);
            mac.update((byte) counter++);
            byte[] block = mac.doFinal();
            int copy = Math.min(block.length, length - written);
            System.arraycopy(block, 0, result, written, copy);
            written += copy;
            Arrays.fill(previous, (byte) 0);
            previous = block;
        }
        Arrays.fill(previous, (byte) 0);
        Arrays.fill(pseudoRandomKey, (byte) 0);
        return result;
    }
}
