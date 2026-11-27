package org.signalarchiver.viewer;

import android.database.sqlite.SQLiteException;
import android.database.sqlite.SQLiteFullException;
import com.example.signalarchivereader.backup.BackupException;
import java.io.EOFException;
import java.io.FileNotFoundException;

/** Maps import errors to fixed text. Runtime details and all backup values stay private. */
final class LegacyImportStatus {
    enum Kind {
        PASSPHRASE("LEGACY-KEY", "Enter all 30 digits from the Signal backup passphrase."),
        AUTHENTICATION("LEGACY-AUTH", "The backup could not be authenticated. Check the passphrase and that the file was copied completely."),
        DOCUMENT("LEGACY-FILE", "The selected backup file could not be read. Try selecting a local copy."),
        INCOMPLETE("LEGACY-END", "The backup ended early or has extra data at the end. Check that you have a complete copy."),
        LAYOUT("LEGACY-LAYOUT", "This backup uses a legacy table layout the viewer cannot read yet."),
        ATTACHMENT("LEGACY-MEDIA", "An attachment could not be authenticated or matched to its message."),
        SOURCE_LIMIT("LEGACY-SOURCE-LIMIT", "This backup exceeds the viewer’s message, record, or storage budget for one backup."),
        ARCHIVE_LIMIT("LEGACY-ARCHIVE-LIMIT", "This archive reached a retained-source, message, or text storage limit."),
        STORAGE_FULL("LEGACY-SPACE", "Android reported that storage ran out while saving the archive."),
        STORAGE("LEGACY-STORAGE", "The viewer could not save the import to local archive storage."),
        RECORD("LEGACY-RECORD", "The viewer could not read a record in this backup."),
        OTHER("LEGACY-IMPORT", "The viewer could not finish importing this backup.");

        final String code;
        final String explanation;

        Kind(String code, String explanation) {
            this.code = code;
            this.explanation = explanation;
        }
    }

    private LegacyImportStatus() {}

    static Kind from(Exception failure) {
        // Match exception classes and a closed list of trusted messages, never display input text.
        Throwable cause = failure;
        for (int depth = 0; cause != null && depth < 4; depth++, cause = cause.getCause()) {
            if (cause instanceof SQLiteFullException) return Kind.STORAGE_FULL;
            if (cause instanceof SQLiteException) return Kind.STORAGE;
            if (cause instanceof FileNotFoundException || cause instanceof SecurityException)
                return Kind.DOCUMENT;
            if (cause instanceof EOFException) return Kind.INCOMPLETE;
            if (cause instanceof BackupException.UnsupportedProfile) return Kind.LAYOUT;
            String message = cause.getMessage();
            if (message != null) {
                Kind known = knownMessage(message);
                if (known != null) return known;
            }
        }
        return failure instanceof BackupException ? Kind.RECORD : Kind.OTHER;
    }

    private static Kind knownMessage(String message) {
        return switch (message) {
            case "Enter all 30 digits from the Signal backup passphrase" -> Kind.PASSPHRASE;
            case "Incorrect passphrase or damaged backup (authentication failed)",
                 "Incorrect passphrase or invalid backup frame", "Could not decode encrypted frame length" -> Kind.AUTHENTICATION;
            case "Damaged attachment (authentication failed)", "Legacy media identity or size mismatch",
                 "Unmatched binary frame", "Legacy media has no parent message",
                 "attachment length mismatch", "attachment missing binary" -> Kind.ATTACHMENT;
            case "Trailing bytes after backup end", "Unexpected data after end marker" -> Kind.INCOMPLETE;
            case "The selected backup document is unavailable", "Backup document unavailable",
                 "Backup selection expired" -> Kind.DOCUMENT;
            case "Unsupported Signal v298 table layout", "This is not a supported Signal backup (invalid header)",
                 "Backup does not start with a Signal header" -> Kind.LAYOUT;
            case "record count exceeds bound", "text exceeds aggregate bound", "message count exceeded",
                 "Legacy row budget exceeded", "Legacy text budget exceeded", "Legacy media budget exceeded",
                 "Invalid media bounds", "Backup frame budget exceeded", "Legacy message budget exceeded",
                 "Legacy catalog budget exceeded", "Legacy message text budget exceeded" -> Kind.SOURCE_LIMIT;
            case "Retained archive limit exceeded", "Too many retained backup sources", "Paged legacy archive limit exceeded" -> Kind.ARCHIVE_LIMIT;
            default -> null;
        };
    }
}
