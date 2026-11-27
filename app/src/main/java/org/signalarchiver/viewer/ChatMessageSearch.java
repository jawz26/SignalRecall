package org.signalarchiver.viewer;

import org.signalarchiver.viewer.store.Vault;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

/** Reads one bounded slice of a single conversation without writing a search index. */
final class ChatMessageSearch {
    static final int RESULTS_PER_PAGE = 20;
    private static final int SCAN_WINDOW = 80;
    private static final int EXCERPT_LENGTH = 320;

    record Hit(int offset, long time, String sender, String excerpt) {}
    record Slice(List<Hit> hits, int nextOffset, boolean exhausted) {}

    private ChatMessageSearch() {}

    static Pattern term(String text) {
        String trimmed = text.trim();
        return trimmed.isEmpty() ? null : Pattern.compile(Pattern.quote(trimmed),
                Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
    }

    static Slice read(Vault archive, String chat, Pattern term, int offset, int remaining,
                      BooleanSupplier cancelled) throws Exception {
        if (remaining < 1 || remaining > RESULTS_PER_PAGE) {
            throw new IllegalArgumentException("Invalid conversation search window");
        }
        var hits = new ArrayList<Hit>(remaining);
        if (cancelled.getAsBoolean()) return new Slice(hits, offset, false);
        var rows = archive.recentMessages(chat, offset, SCAN_WINDOW);
        int read = 0;
        for (var row : rows) {
            if (cancelled.getAsBoolean() || hits.size() == remaining) break;
            read++;
            if (row.body == null) continue;
            var match = term.matcher(row.body);
            if (!match.find()) continue;
            String sender = Boolean.TRUE.equals(row.outgoing) ? "You" : row.displaySender;
            if (sender == null || sender.isBlank()) {
                sender = Boolean.FALSE.equals(row.outgoing) ? "Incoming" : "Sender unavailable";
            }
            hits.add(new Hit(offset + read - 1, row.timestampMillis, sender, excerpt(row.body, match.start())));
        }
        return new Slice(List.copyOf(hits), offset + read, read == rows.size() && rows.size() < SCAN_WINDOW);
    }

    private static String excerpt(String body, int match) {
        if (body.length() <= EXCERPT_LENGTH) return body;
        int start = Math.min(Math.max(0, match - 64), body.length() - EXCERPT_LENGTH);
        if (Character.isLowSurrogate(body.charAt(start)) && start > 0) start--;
        int end = Math.min(start + EXCERPT_LENGTH, body.length());
        if (Character.isHighSurrogate(body.charAt(end - 1)) && end < body.length()) end++;
        return (start == 0 ? "" : "…") + body.substring(start, end) + (end == body.length() ? "" : "…");
    }
}
