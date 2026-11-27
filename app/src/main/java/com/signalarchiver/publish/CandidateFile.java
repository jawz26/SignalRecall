package com.signalarchiver.publish;

import java.util.Locale;
import java.util.Objects;

/** One verified regular file in the app-private SignalBackups candidate. */
public record CandidateFile(String relativePath, long size, String sha256Hex) {

    public CandidateFile {
        relativePath = RelativePaths.requireValid(relativePath);
        if (size < 0) {
            throw new IllegalArgumentException("size");
        }
        sha256Hex = Objects.requireNonNull(sha256Hex, "sha256Hex");
        if (sha256Hex.length() != 64) {
            throw new IllegalArgumentException("sha256Hex");
        }
        for (int i = 0; i < sha256Hex.length(); i++) {
            if (Character.digit(sha256Hex.charAt(i), 16) < 0) {
                throw new IllegalArgumentException("sha256Hex");
            }
        }
        sha256Hex = sha256Hex.toLowerCase(Locale.ROOT);
    }
}
