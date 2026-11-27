package org.signalarchiver.viewer.store;

import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportCatalog;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportOmission;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportReaction;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportReceipt;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportRow;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import org.signal.archive.proto.ChatItem;
import org.signal.archive.proto.Reaction;
import org.signal.archive.proto.SendStatus;


/** Associates bounded legacy auxiliary rows with the exact retained message key. */
final class LegacyAuxiliaryFrames {
    private final ExportCatalog catalog;
    private final UUID owner;
    private final Consumer<ExportOmission> omit;
    private final Map<String, List<ExportReaction>> reactions = new HashMap<>();
    private final Map<String, List<ExportReceipt>> receipts = new HashMap<>();
    private final HashSet<String> selected = new HashSet<>();

    LegacyAuxiliaryFrames(ExportCatalog catalog, UUID owner, Consumer<ExportOmission> omit) {
        this.catalog = catalog;
        this.owner = owner;
        this.omit = omit;
        for (var row : catalog.reactions()) {
            reactions.computeIfAbsent(row.message(), ignored -> new ArrayList<>()).add(row);
        }
        for (var row : catalog.receipts()) {
            receipts.computeIfAbsent(row.message(), ignored -> new ArrayList<>()).add(row);
        }
    }

    void select(ExportRow row, boolean groupChat, long peer, LongConsumer addContact) {
        String record = row.message().key();
        if (!reactions.containsKey(record) && !receipts.containsKey(record)) return;
        if (row.remoteDeleted()) return;
        selected.add(record);
        var authors = new HashSet<ContactIdentity>();
        reactions.computeIfPresent(record, (key, rows) -> {
            rows.removeIf(reaction -> {
                ContactIdentity author = contact(reaction.author());
                if (author == null || (row.viewOnce() && reaction.author() != peer && !owner.equals(author.aci()))
                        || !authors.add(author)) {
                    omit.accept(ExportOmission.REACTIONS);
                    return true;
                }
                if (!owner.equals(author.aci())) addContact.accept(reaction.author());
                return false;
            });
            return rows;
        });
        var recipients = new HashSet<ContactIdentity>();
        receipts.computeIfPresent(record, (key, rows) -> {
            rows.removeIf(receipt -> {
                ContactIdentity recipient = contact(receipt.recipient());
                if (!groupChat || !row.outgoing() || recipient == null || owner.equals(recipient.aci())
                        || !recipients.add(recipient)) {
                    omit.accept(ExportOmission.GROUP_RECEIPTS);
                    return true;
                }
                addContact.accept(receipt.recipient());
                return false;
            });
            return rows;
        });
    }

    void countUnselected() {
        countUnselected(reactions, ExportOmission.REACTIONS);
        countUnselected(receipts, ExportOmission.GROUP_RECEIPTS);
    }

    private void countUnselected(Map<String, ? extends List<?>> rows, ExportOmission reason) {
        rows.entrySet().removeIf(entry -> {
            if (selected.contains(entry.getKey())) return false;
            for (int i = 0; i < entry.getValue().size(); i++) omit.accept(reason);
            return true;
        });
    }

    private record ContactIdentity(UUID aci, Long e164) {}

    private ContactIdentity contact(long id) {
        if (!catalog.hasContact(id)) return null;
        return new ContactIdentity(catalog.acis().get(id), catalog.phoneContacts().get(id));
    }

    List<Reaction> apply(String record, Map<Long, Long> contacts, ChatItem.Builder item) {
        var mappedReactions = new ArrayList<Reaction>();
        for (var row : reactions.getOrDefault(record, List.of())) {
            long author = owner.equals(catalog.acis().get(row.author())) ? 1 : contacts.get(row.author());
            mappedReactions.add(new Reaction.Builder().authorId(author).emoji(row.emoji())
                    .sentTimestamp(row.sent()).sortOrder(row.received()).build());
        }

        var statuses = new ArrayList<SendStatus>();
        for (var row : receipts.getOrDefault(record, List.of())) {
            statuses.add(status(row, contacts.get(row.recipient())));
        }
        if (!statuses.isEmpty()) {
            item.outgoing(item.outgoing.newBuilder().sendStatus(statuses).build());
        }
        return mappedReactions;
    }

    private static SendStatus status(ExportReceipt row, long recipient) {
        var builder = new SendStatus.Builder().recipientId(recipient).timestamp(row.timestamp());
        switch (row.status()) {
            case -1, 4 -> builder.skipped(new SendStatus.Skipped.Builder().build());
            case 0 -> builder.sent(new SendStatus.Sent.Builder().sealedSender(row.sealedSender()).build());
            case 1 -> builder.delivered(new SendStatus.Delivered.Builder().sealedSender(row.sealedSender()).build());
            case 2 -> builder.read(new SendStatus.Read.Builder().sealedSender(row.sealedSender()).build());
            case 3 -> builder.viewed(new SendStatus.Viewed.Builder().sealedSender(row.sealedSender()).build());
            case 5 -> builder.failed(new SendStatus.Failed.Builder()
                    .reason(SendStatus.Failed.FailureReason.UNKNOWN).build());
            default -> throw new IllegalArgumentException("Unrecognized archived group receipt");
        }
        return builder.build();
    }
}
