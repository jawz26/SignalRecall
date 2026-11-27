package com.example.signalarchivereader.backup;

import java.nio.charset.StandardCharsets;

/** Credential rules for legacy-compatible, single-file backup archives. */
public enum PassphraseMode {
    LEGACY_30_DIGIT,
    CUSTOM_SINGLE_FILE;

    public String validateAndNormalize(String passphrase) throws BackupException {
        if (this == LEGACY_30_DIGIT) {
            String value = passphrase == null ? "" : passphrase;
            StringBuilder digits = new StringBuilder(30);
            for (int i = 0; i < value.length(); i++) {
                char character = value.charAt(i);
                if (character >= '0' && character <= '9') digits.append(character);
            }
            if (digits.length() != 30) {
                throw new BackupException("Enter all 30 digits from the Signal backup passphrase");
            }
            return digits.toString();
        }

        String value = passphrase == null ? "" : passphrase;
        int codePoints = value.codePointCount(0, value.length());
        if (codePoints == 0) {
            throw new BackupException("Enter the archive passphrase");
        }
        if (codePoints > 128 || value.getBytes(StandardCharsets.UTF_8).length > 512) {
            throw new BackupException("Custom passphrase must be at most 128 characters");
        }
        for (int offset = 0; offset < value.length();) {
            int codePoint = value.codePointAt(offset);
            if (Character.isISOControl(codePoint)) {
                throw new BackupException("Custom passphrase cannot contain control characters");
            }
            offset += Character.charCount(codePoint);
        }
        return value;
    }
}
