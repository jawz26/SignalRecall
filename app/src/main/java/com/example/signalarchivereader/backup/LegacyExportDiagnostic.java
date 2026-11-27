package com.example.signalarchivereader.backup;

import java.util.EnumMap;

/** Fixed labels and counts for a single authenticated legacy backup. */
public final class LegacyExportDiagnostic {
    private LegacyExportDiagnostic() {}

    public record Scan(String digest, int messageCount, String report) {}

    enum Feature {
        REACTION("Reactions"),
        MENTION("Mentions"),
        GROUP_RECEIPTS("Group receipt rows"),
        POLL("Polls"),
        POLL_VOTE("Poll votes"),
        DIRECTION_FIELDS("Messages missing supported direction or time fields"),
        MESSAGE_TYPE("Messages with an unsupported type"),
        TIMER("Messages with expiration timers"),
        VIEW_ONCE("View-once messages"),
        STORY("Story-related messages"),
        EDIT("Messages with edit or revision records"),
        CONTACT_SHARE("Messages with contact shares"),
        LINK_PREVIEW("Messages with link previews"),
        TEXT_RANGES("Messages with text ranges"),
        EXTRA_FIELDS("Messages with extra details"),
        QUOTE_UNSUPPORTED("Messages with unsupported quote details"),
        QUOTED_MEDIA("Quoted attachment rows"),
        MISSING_IDENTITY("Used direct contacts with no verified account ID"),
        GROUP("Used threads with missing or unsupported group details"),
        DUPLICATE("Duplicate sender and sent time detected");

        final String label;
        Feature(String label) { this.label = label; }
    }

    static final class Counts {
        private final EnumMap<Feature, Integer> values = new EnumMap<>(Feature.class);
        int containerVersion;
        int databaseVersion;

        void count(Feature feature) {
            values.merge(feature, 1, Integer::sum);
        }

        Scan scan(LegacyLayoutReader.Source source) {
            var text = new StringBuilder("Legacy export diagnostic v1\n");
            line(text, "Container version", containerVersion);
            line(text, "Database version", databaseVersion);
            line(text, "Messages scanned", source.messageCount());
            text.append("First reader export blocker: ").append(gapLabel(source.exportGap())).append('\n');
            line(text, "Unavailable attachment files", source.missingMedia());
            if (!values.isEmpty()) {
                text.append("\nRecords and features observed (counts can overlap)\n");
                values.forEach((feature, count) -> line(text, feature.label, count));
            }
            return new Scan(source.digest(), source.messageCount(), text.toString().stripTrailing());
        }

        private static void line(StringBuilder text, String label, int value) {
            text.append(label).append(": ").append(value).append('\n');
        }

        private static String gapLabel(LegacyLayoutReader.ExportGap gap) {
            return switch (gap) {
                case NONE -> "None detected by the legacy reader";
                case MESSAGE_TYPE -> "Unsupported message type";
                case MESSAGE_DETAILS -> "Unsupported message details";
                case QUOTE -> "Reply targets or quoted media";
                case GROUP -> "Group details";
                case IDENTITY -> "Participant identities";
                case CALL -> "Call records";
                case CAPTURE_LIMIT -> "Export detail size limit";
            };
        }
    }
}
