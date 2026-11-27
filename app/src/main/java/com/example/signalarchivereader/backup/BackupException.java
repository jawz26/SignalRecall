package com.example.signalarchivereader.backup;

import java.io.IOException;

/** A safe, user-displayable description of a malformed or unsupported backup. */
public class BackupException extends IOException {
    public static final class UnsupportedProfile extends BackupException {
        public UnsupportedProfile(String message) { super(message); }
    }

    public BackupException(String message) {
        super(message);
    }

    public BackupException(String message, Throwable cause) {
        super(message, cause);
    }
}
