package org.signalarchiver.viewer;

import org.signalarchiver.viewer.store.Vault;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Read-only, bounded media catalog for one chat at a time.
 *
 * <p>This class never loads attachment contents and never performs a full-chat
 * scan. Each {@link #read} call inspects at most {@value #MAX_MESSAGES_PER_PAGE}
 * messages supplied by {@link Vault#recentMediaRows(String, int, int)}, which is
 * already newest-first in display order.</p>
 */
public final class ChatMediaPage {

    /** Upper bound on Vault messages inspected by one page read. */
    private static final int MAX_MESSAGES_PER_PAGE = 48;

    private ChatMediaPage() {}

    public enum Kind {
        VISUAL,
        AUDIO,
        FILES
    }

    public record Item(String messageId, int index, String mime, String name, int messageOffset) {}

    public record Page(List<Item> items, int nextOffset, boolean exhausted) {
        public Page {
            if (items == null) {
                items = List.of();
            } else {
                items = List.copyOf(items);
            }
        }
    }

    /**
     * Classifies an attachment summary MIME type. Missing, blank, or unknown
     * types are treated as {@link Kind#FILES}.
     */
    public static Kind kind(String mime) {
        if (mime == null) {
            return Kind.FILES;
        }

        String normalized = mime.trim();
        int parameterStart = normalized.indexOf(';');
        if (parameterStart >= 0) {
            normalized = normalized.substring(0, parameterStart).trim();
        }
        normalized = normalized.toLowerCase(Locale.ROOT);

        if (normalized.isEmpty()) {
            return Kind.FILES;
        }
        if (normalized.startsWith("image/") || normalized.startsWith("video/")) {
            return Kind.VISUAL;
        }
        if (normalized.startsWith("audio/")) {
            return Kind.AUDIO;
        }
        return Kind.FILES;
    }

    /**
     * Extracts matching attachment summaries from one message without changing
     * their original attachment-list order. {@link Item#index()} is always the
     * original index within the message, including when earlier attachments are
     * filtered out.
     */
    public static List<Item> items(Vault.Message message, Kind kind, int messageOffset) {
        Objects.requireNonNull(kind, "kind");

        return message == null ? List.of() : items(message.id, message.attachments, kind, messageOffset);
    }

    private static List<Item> items(String messageId, List<Vault.AttachmentInfo> attachments, Kind kind,
                                    int messageOffset) {
        if (attachments == null || attachments.isEmpty()) {
            return List.of();
        }

        List<Item> result = new ArrayList<>();

        for (int i = 0; i < attachments.size(); i++) {
            Vault.AttachmentInfo attachment = attachments.get(i);
            if (attachment == null) {
                continue;
            }

            String mime = attachment.mime();
            if (kind(mime) != kind) {
                continue;
            }

            result.add(new Item(messageId, i, mime, attachment.name(), messageOffset));
        }

        return result.isEmpty() ? List.of() : List.copyOf(result);
    }

    /**
     * Reads one bounded catalog page for the supplied chat.
     *
     * @param vault          source archive; only the supplied chat ID is queried
     * @param chatId         chat to catalog
     * @param kind           media category to select
     * @param messageOffset  newest-first message offset to start from
     * @return matching items in newest-message-first order, the next message
     *         offset, and whether the end of the chat was reached
     */
    public static Page read(Vault vault, String chatId, Kind kind, int messageOffset) throws Exception {
        return read(vault, chatId, kind, messageOffset, MAX_MESSAGES_PER_PAGE);
    }

    /**
     * Bounded overload for callers that need a smaller read window. The size may
     * never exceed 48 messages.
     */
    public static Page read(
            Vault vault,
            String chatId,
            Kind kind,
            int messageOffset,
            int messagePageSize) throws Exception {

        Objects.requireNonNull(vault, "vault");
        Objects.requireNonNull(chatId, "chatId");
        Objects.requireNonNull(kind, "kind");

        if (messageOffset < 0) {
            throw new IllegalArgumentException("messageOffset must be non-negative");
        }
        if (messagePageSize < 1 || messagePageSize > MAX_MESSAGES_PER_PAGE) {
            throw new IllegalArgumentException(
                    "messagePageSize must be between 1 and " + MAX_MESSAGES_PER_PAGE);
        }

        List<Vault.MediaRow> messages =
                vault.recentMediaRows(chatId, messageOffset, messagePageSize);

        if (messages == null || messages.isEmpty()) {
            return new Page(List.of(), messageOffset, true);
        }

        List<Item> collected = new ArrayList<>();
        for (int i = 0; i < messages.size(); i++) {
            var row = messages.get(i);
            collected.addAll(items(row.messageId(), row.attachments(), kind, messageOffset + i));
        }

        int consumed = messages.size();
        int nextOffset = messageOffset + consumed;
        boolean exhausted = consumed < messagePageSize;

        return new Page(collected, nextOffset, exhausted);
    }

}
