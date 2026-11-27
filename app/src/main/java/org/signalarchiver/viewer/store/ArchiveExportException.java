package org.signalarchiver.viewer.store;

import java.io.IOException;

/** Export refusals with user-facing text that contains no backup data or file paths. */
public final class ArchiveExportException extends IOException {
    public enum Reason {
        PARTIAL_CONFIRMATION("Review the export omissions before choosing a destination."),
        BUSY("The archive is busy. Wait for the current import to finish and try again."),
        VIEWER_HISTORY("This archive does not have a verified exportable history. You can still view its chats and available media."),
        MISSING_SOURCE_DETAILS("The archive is missing export records for one or more backups."),
        UNBOUND_SOURCES("There is not enough verified account information to merge these backups for export."),
        DIFFERENT_ACCOUNTS("The saved backups have different verified account bindings."),
        UNSUPPORTED_SOURCE_SET("This combination of saved backups cannot be exported as a complete modern backup."),
        UNMATCHED_LEGACY_SOURCE("Choose the exact legacy backup originally imported into this archive."),
        UNSUPPORTED_LEGACY_RECORDS("This backup contains legacy records that this version cannot export faithfully."),
        OLD_ARCHIVE("This archive was created by an older reader. Import the original backup into a fresh archive to check export support."),
        UNVERIFIED_ACCOUNT("The archive is missing verified Signal account information required for export."),
        MISSING_MODERN_EVIDENCE("The archive lacks modern export details. Import the original modern backup into a fresh archive to check export support."),
        INVALID_EVIDENCE("The archive’s export details could not be verified."),
        UNSUPPORTED_HISTORY("Modern export currently requires one verified 1:1 conversation with supported messages and attachments."),
        DIFFERENT_PROFILE_KEYS("The verified legacy sources contain different profile keys. Export stopped before writing.");

        private final String notice;

        Reason(String notice) { this.notice = notice; }
    }

    private final Reason reason;

    ArchiveExportException(Reason reason) {
        this(reason, reason.notice);
    }

    ArchiveExportException(Reason reason, String notice) {
        super(notice);
        this.reason = reason;
    }

    public Reason reason() { return reason; }

    public String notice() { return getMessage(); }

    public boolean canRefreshLegacySource() {
        return (reason == Reason.VIEWER_HISTORY || reason == Reason.MISSING_SOURCE_DETAILS)
                && reason.notice.equals(notice());
    }
}
