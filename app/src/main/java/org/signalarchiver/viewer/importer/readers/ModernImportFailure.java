package org.signalarchiver.viewer.importer.readers;

import java.io.IOException;
import java.util.Arrays;

/** User-facing categories keep provider paths, key material, and backup records private. */
public final class ModernImportFailure extends IOException {
    public enum Stage {
        KEY("MODERN-KEY", "Use all 64 characters shown by Signal. Uppercase letters, #, =, and spaces between groups are accepted."),
        FOLDER("MODERN-FILES", "Android could not read a required snapshot file. Select the parent backup folder."),
        METADATA("MODERN-METADATA", "The snapshot metadata is incomplete or uses an unsupported format."),
        AUTH("MODERN-AUTH", "The snapshot could not be authenticated. Check the recovery key and the source copy."),
        RECORDS("MODERN-RECORDS", "This snapshot contains records the viewer could not read."),
        MEDIA("MODERN-MEDIA", "A referenced media file failed verification. Check that the backup folder was copied completely."),
        LIMIT("MODERN-LIMIT", "The snapshot exceeds the viewer’s current size or record limit."),
        STORAGE("MODERN-STORAGE", "Could not store this snapshot. Check available space and the archive.");

        public final String code;
        public final String explanation;
        Stage(String code, String explanation) {
            this.code = code;
            this.explanation = explanation;
        }
    }

    private final Stage stage;

    ModernImportFailure(Stage stage, Throwable cause) {
        super(stage.code, cause);
        this.stage = stage;
    }

    public static Stage of(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof ModernImportFailure known) return known.stage;
        }
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof ModernEncryptedStream.StreamException stream) {
                return switch (stream.reason) {
                    case WRONG_KEY, MAC_MISMATCH -> Stage.AUTH;
                    case LIMIT -> Stage.LIMIT;
                    case IO, CLOSED -> Stage.STORAGE;
                    case TRUNCATED, EXTRA_BYTES, TRAILING_BYTES -> Stage.FOLDER;
                    case UNSUPPORTED_CLOUD_FORMAT, PROTOCOL, CONSUMER -> Stage.RECORDS;
                };
            }
            if (cause instanceof SecurityException) return Stage.FOLDER;
        }
        return Stage.STORAGE;
    }

    public static char[] normalizeKey(char[] input) throws ModernImportFailure {
        char[] cleaned = new char[64];
        int count = 0;
        boolean success = false;
        try {
            for (char value : input) {
                if (Character.isWhitespace(value) || Character.isSpaceChar(value)) continue;
                value = switch (value) {
                    case '#' -> 'o';
                    case '=' -> '0';
                    default -> value >= 'A' && value <= 'Z' ? (char) (value + ('a' - 'A')) : value;
                };
                if (count == cleaned.length || !isKeyCharacter(value)) throw new ModernImportFailure(Stage.KEY, null);
                cleaned[count++] = value;
            }
            if (count != cleaned.length) throw new ModernImportFailure(Stage.KEY, null);
            success = true;
            return cleaned;
        } finally {
            if (!success) Arrays.fill(cleaned, '\0');
        }
    }

    private static boolean isKeyCharacter(char c) {
        return c >= 'a' && c <= 'z' || c >= '0' && c <= '9';
    }
}
