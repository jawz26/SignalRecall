package org.signalarchiver.viewer.store;

import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportOmission;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportRevision;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportRow;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/** Verifies legacy edit ancestry before retaining earlier text revisions. */
final class LegacyRevisionFrames {
    private static final long MEMORY_BUDGET = 8L << 20;
    private static final long CHAIN_BUDGET = 256L << 10;
    private final Map<String, ExportRevision> links;
    private final Consumer<ExportOmission> omit;
    private final Map<String, ExportRow> current = new HashMap<>();
    private final Map<String, List<ExportRow>> grouped = new HashMap<>();
    private long bytes;

    LegacyRevisionFrames(Map<String, ExportRevision> links, Consumer<ExportOmission> omit) {
        this.links = links;
        this.omit = omit;
    }

    boolean takePrevious(ExportRow row, boolean hasMedia) {
        var link = links.get(row.message().key());
        if (link == null || link.latest() == null) return false;
        long cost = charge(row);
        if (hasMedia || row.message().body() == null || row.message().body().isBlank()
                || cost > MEMORY_BUDGET - bytes) {
            omit.accept(ExportOmission.EDITS);
        } else {
            grouped.computeIfAbsent(link.latest(), ignored -> new ArrayList<>()).add(row);
            bytes += cost;
        }
        return true;
    }

    void retainCurrent(ExportRow row) {
        var link = links.get(row.message().key());
        if (link != null && link.latest() == null && link.original() != null) {
            long cost = charge(row);
            if (cost <= MEMORY_BUDGET - bytes) {
                current.put(row.message().key(), row);
                bytes += cost;
            }
        }
    }

    void validate() {
        grouped.entrySet().removeIf(entry -> {
            var finalRow = current.get(entry.getKey());
            var revisions = entry.getValue();
            if (finalRow == null || !verified(finalRow, revisions)) {
                for (int i = 0; i < revisions.size(); i++) omit.accept(ExportOmission.EDITS);
                return true;
            }
            revisions.sort(Comparator.comparingLong(row -> row.message().sent()));
            return false;
        });
    }

    List<ExportRow> previous(String id) {
        return grouped.getOrDefault(id, List.of());
    }

    Iterable<List<ExportRow>> allPrevious() {
        return grouped.values();
    }

    private boolean verified(ExportRow finalRow, List<ExportRow> revisions) {
        String original = links.get(finalRow.message().key()).original();
        long bytes = charge(finalRow);
        boolean foundOriginal = false;
        var sentTimes = new java.util.HashSet<Long>();
        for (var row : revisions) {
            var message = row.message();
            String sourceOriginal = links.get(message.key()).original();
            boolean root = message.key().equals(original) && sourceOriginal == null;
            if (!(root || original.equals(sourceOriginal)) || row.from() != finalRow.from()
                    || row.to() != finalRow.to() || row.outgoing() != finalRow.outgoing()
                    || message.thread() != finalRow.message().thread()
                    || message.sent() >= finalRow.message().sent()
                    || !sentTimes.add(message.sent())) return false;
            bytes += charge(row);
            if (bytes > CHAIN_BUDGET) return false;
            foundOriginal |= root;
        }
        return foundOriginal;
    }

    private static long charge(ExportRow row) {
        String body = row.message().body();
        String quote = row.quote() == null ? null : row.quote().body();
        return 256L + (body == null ? 0 : 3L * body.length()) + (quote == null ? 0 : 3L * quote.length());
    }
}
