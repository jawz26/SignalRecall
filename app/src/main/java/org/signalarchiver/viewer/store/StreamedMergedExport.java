package org.signalarchiver.viewer.store;

import com.example.signalarchivereader.backup.ModernSnapshotKeys;
import com.signalarchiver.publish.TreeCandidate;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;

import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.UUID;
import okio.ByteString;
import org.signal.archive.proto.ChatItem;
import org.signal.archive.proto.Frame;
import org.signalarchiver.viewer.importer.ImportModel;

/** Reconciles one account-bound legacy and modern 1:1 history for export. */
final class StreamedMergedExport {
    private static final int MAX_INDEX_ITEMS = 1_000_000;
    static final String CHAT_ID = "streamed-merged:1";

    private StreamedMergedExport() {}

    private record Item(VaultModernFrames.Proof proof, long ordinal, long sent, long received,
                        boolean outgoing, boolean message, int sources) {
        String id() { return (proof.legacyOwner() == null ? "modern:" : "legacy:") + ordinal; }
    }

    private static final class History {
        byte[] header;
        Frame account, self, contact, chat;
        final Map<ByteString, Item> first = new HashMap<>();
        final java.util.Set<ByteString> ambiguous = new java.util.HashSet<>();
        boolean hasItems;
    }

    static TreeCandidate write(Path folder, char[] recoveryKey, VaultModernFrames frames,
                               VaultModernFrames.MixedProof proof, VaultStreamMedia media,
                               BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        return plan(frames, proof, media, cancelled).write(folder, recoveryKey, media, cancelled);
    }

    static Plan plan(VaultModernFrames frames, VaultModernFrames.MixedProof proof, VaultStreamMedia media,
                     BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        if (proof.modern().frameCount() + proof.legacy().frameCount() > MAX_INDEX_ITEMS) throw unsupported();
        var items = new ArrayList<Item>();
        History modern = read(frames, proof, proof.modern(), media, items, cancelled);
        History legacy = read(frames, proof, proof.legacy(), media, items, cancelled);
        if (!modern.contact.recipient.contact.aci.equals(legacy.contact.recipient.contact.aci)) throw unsupported();
        merge(legacy, modern, items, cancelled);
        return new Plan(proof.legacy().legacyOwner(), frames, modern, items);
    }

    static final class Plan {
        private final UUID owner;
        private final VaultModernFrames frames;
        private final List<Item> items;
        private final List<Item> messages;
        private final String title;

        private final byte[] header;
        private final List<Frame> prefix;

        Plan(UUID owner, VaultModernFrames frames, History anchor, List<Item> items) {
            this.owner = owner;
            this.frames = frames;
            header = anchor.header;
            prefix = List.of(anchor.account, anchor.self, anchor.contact, anchor.chat);
            this.items = List.copyOf(items);
            this.messages = items.stream().filter(Item::message).toList();
            String name = org.signalarchiver.viewer.importer.readers.ModernVaultRows
                    .contactDisplayName(anchor.contact.recipient.contact);
            title = name == null ? "Conversation" : name;
        }

        Vault.Chat chat() throws IOException, GeneralSecurityException {
            Item last = messages.isEmpty() ? null : messages.get(messages.size() - 1);
            return new Vault.Chat(CHAT_ID, title, last == null ? null : body(readItem(last)),
                    last == null ? 0 : last.received);
        }

        List<Vault.Message> messages(int offset, int limit, boolean recent, VaultStreamMedia media)
                throws IOException, GeneralSecurityException {
            var views = new ArrayList<Vault.Message>();
            for (int i = offset; i < messages.size() && views.size() < limit; i++) {
                Item item = messages.get(recent ? messages.size() - 1 - i : i);
                boolean outgoing = item.outgoing;
                var parts = links(item, media).items();
                var metadata = parts.stream().map(part ->
                        new Vault.AttachmentInfo(part.mime(), part.name(), part.size())).toList();
                long size = parts.stream().mapToLong(VaultStreamMedia.Item::size).sum();
                views.add(new Vault.Message(item.id(), item.received, outgoing, body(readItem(item)),
                        outgoing ? owner.toString() : null, item.sources,
                        (int) Math.min(size, Integer.MAX_VALUE), outgoing ? null : title, metadata));
            }
            return views;
        }

        Vault.Attachment attachment(String id, int index, VaultStreamMedia media)
                throws IOException, GeneralSecurityException {
            if (index < 0) return null;
            for (Item item : messages) {
                if (!item.id().equals(id)) continue;
                var record = links(item, media);
                if (index >= record.items().size()) return null;
                var part = record.items().get(index);
                return new Vault.Attachment(part.mime(), null, media.open(record, part), part.size());
            }
            return null;
        }

        private ChatItem readItem(Item item) throws IOException, GeneralSecurityException {
            var value = new ChatItem[1];
            frames.readFrame(item.proof, item.ordinal, frame -> {
                value[0] = Frame.ADAPTER.decode(frame.data()).chatItem;
                if (value[0] == null) throw new IOException("Missing indexed message");
            });
            return value[0];
        }

        private static String body(ChatItem item) {
            var text = item.standardMessage.text;
            return text == null ? null : text.body;
        }

        private TreeCandidate write(Path folder, char[] recoveryKey, VaultStreamMedia media,
                                    BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
            byte[] backupId = ModernSnapshotKeys.backupIdForOwner(recoveryKey, owner);
            try {
                return OfflineSnapshot.writeRetained(folder, recoveryKey, backupId, (out, shared, names) -> {
                    LocalBackupMain.frame(out, header.clone());
                    for (Frame row : prefix) LocalBackupMain.frame(out, row.encode());
                    for (Item item : items) {
                        OfflineSnapshot.check(cancelled);
                        frames.readFrame(item.proof, item.ordinal, link -> {
                            var value = decodeItem(link);
                            var builder = value.newBuilder().chatId(prefix.get(3).chat.id)
                                    .authorId(item.outgoing ? prefix.get(1).recipient.id : prefix.get(2).recipient.id);
                            if (item.outgoing) {
                                builder.outgoing(value.outgoing.newBuilder().dateReceived(item.received).build());
                            } else {
                                builder.incoming(value.incoming.newBuilder().dateReceived(item.received).build());
                            }
                            var frame = new Frame.Builder().chatItem(builder.build()).build();
                            var rewritten = VaultModernFrames.materialize(item.proof, link, frame, media,
                                    shared, names, cancelled);
                            LocalBackupMain.frame(out, rewritten.encode());
                        });
                    }
                }, cancelled);
            } finally { Arrays.fill(backupId, (byte) 0); }
        }

        private VaultStreamMedia.Record links(Item item, VaultStreamMedia media)
                throws IOException, GeneralSecurityException {
            if (item.proof.legacyOwner() == null) return media.findBySource(item.proof.source(), "modern:" + item.ordinal);
            var result = new VaultStreamMedia.Record[1];
            frames.readFrame(item.proof, item.ordinal,
                    ref -> result[0] = media.findBySource(item.proof.source(), ref.record()));
            return result[0];
        }
    }

    private static ChatItem decodeItem(VaultModernFrames.NativeFrame link) throws IOException {
        var value = Frame.ADAPTER.decode(link.data()).chatItem;
        if (value == null) throw new IOException("Missing indexed message");
        return value;
    }

    private record Endpoints(String account, String owner, String peer, String address,
                             ImportModel.Conversation chat) {}

    private static History read(VaultModernFrames frames, VaultModernFrames.MixedProof mixed,
                                VaultModernFrames.Proof proof, VaultStreamMedia media, List<Item> distinct,
                                BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        History result = new History();
        var verified = new Endpoints[1];
        frames.scan(proof, cancelled, entry -> {
            if (entry.ordinal() == 0) {
                result.header = entry.data().clone();
                return;
            }
            Frame frame = Frame.ADAPTER.decode(entry.data());
            if (frame.account != null && entry.ordinal() == 1) {
                result.account = frame;
            } else if (frame.recipient != null && frame.recipient.self != null && result.self == null) {
                result.self = frame;
            } else if (frame.recipient != null && frame.recipient.contact != null && result.contact == null
                    && frame.recipient.contact.aci != null && frame.recipient.contact.aci.size() == 16) {
                result.contact = frame;
            } else if (frame.chat != null && result.chat == null && result.contact != null
                    && result.contact.recipient.id == frame.chat.recipientId) {
                result.chat = frame;
            } else if (frame.chatItem != null && result.self != null && result.chat != null) {
                var item = frame.chatItem;
                boolean outgoing = item.outgoing != null;
                if (item.chatId != result.chat.chat.id || outgoing == (item.incoming != null)
                        || item.authorId != (outgoing ? result.self.recipient.id : result.contact.recipient.id)) {
                    throw unsupported();
                }
                boolean message = item.standardMessage != null;
                if (!message && (item.updateMessage == null || item.updateMessage.individualCall == null)) throw unsupported();
                long received = outgoing ? item.outgoing.dateReceived : item.incoming.dateReceived;
                if (item.dateSent < 0 || received < 0) throw unsupported();
                if (verified[0] == null) verified[0] = endpoints(mixed, result.contact.recipient.contact.aci);
                var row = new Item(proof, entry.ordinal(), item.dateSent, received, outgoing, message, 1);
                stage(result, row, entry, item, verified[0], media, distinct);
                result.hasItems = true;
            } else {
                throw unsupported();
            }
        });
        if (result.header == null || result.account == null || result.self == null
                || result.contact == null || result.chat == null || !result.hasItems) throw unsupported();
        return result;
    }

    private static Endpoints endpoints(VaultModernFrames.MixedProof proofs, ByteString aci) throws IOException {
        String owner = proofs.legacy().legacyOwner().toString();
        var identifier = java.nio.ByteBuffer.wrap(aci.toByteArray());
        String peer = new UUID(identifier.getLong(), identifier.getLong()).toString();
        String selfAddress = "aci:" + owner;
        String peerAddress = "aci:" + peer;
        if (selfAddress.equals(peerAddress)) throw unsupported();
        String account = ByteString.of(proofs.modern().backupId()).hex();
        var chat = new ImportModel.Conversation("merged", account, List.of(selfAddress, peerAddress),
                Boolean.FALSE, peerAddress, peerAddress);
        return new Endpoints(account, owner, peer, peerAddress, chat);
    }

    private static void merge(History legacy, History modern, List<Item> merged, BooleanSupplier cancelled)
            throws IOException {
        for (var entry : modern.first.entrySet()) {
            OfflineSnapshot.check(cancelled);
            var key = entry.getKey();
            Item old = legacy.first.remove(key);
            Item current = entry.getValue();
            if (old != null && !legacy.ambiguous.contains(key) && !modern.ambiguous.contains(key)) {
                merged.add(new Item(current.proof, current.ordinal, current.sent,
                        Math.min(old.received, current.received), current.outgoing, current.message, 2));
            } else {
                if (old != null) merged.add(old);
                merged.add(current);
            }
        }
        merged.addAll(legacy.first.values());
        merged.sort(Comparator.comparingLong(Item::received).thenComparingLong(Item::sent)
                .thenComparing(item -> item.proof.legacyOwner() != null).thenComparingLong(Item::ordinal));
    }

    private static void stage(History index, Item row, VaultModernFrames.NativeFrame ref, ChatItem item,
                              Endpoints endpoints, VaultStreamMedia media, List<Item> distinct)
            throws IOException, GeneralSecurityException {
        var standard = item.standardMessage;
        if (standard == null || standard.longText != null
                || standard.attachments.stream().anyMatch(part -> OfflineSnapshot.unavailable(part.pointer))) {
            distinct.add(row);
            return;
        }
        boolean modern = row.proof.legacyOwner() == null;
        var record = media.findBySource(row.proof.source(), modern ? "modern:" + row.ordinal : ref.record());
        int count = modern ? standard.attachments.size() : ref.attachmentCount();
        if (record.items().size() != count) throw new IOException("Mixed-source media count differs");
        var names = new ArrayList<String>();
        var identities = new ArrayList<ImportModel.AttachmentIdentity>();
        for (int i = 0; i < count; i++) {
            var part = record.items().get(i);
            String hash;
            if (modern) {
                var pointer = standard.attachments.get(i).pointer;
                if (pointer == null || pointer.locatorInfo == null || pointer.locatorInfo.plaintextHash == null
                        || pointer.locatorInfo.plaintextHash.size() != 32
                        || Integer.toUnsignedLong(pointer.locatorInfo.size) != part.size()) throw unsupported();
                hash = pointer.locatorInfo.plaintextHash.hex();
                names.add(pointer.fileName);
            } else {
                hash = part.sha256();
                if (hash == null) throw unsupported();
                names.add(part.name());
            }
            identities.add(new ImportModel.AttachmentIdentity("media:" + i, hash, part.size(), part.mime()));
        }
        String body = standard.text == null ? null : standard.text.body;
        var message = new ImportModel.Message("merged", row.proof.source() + ":" + row.ordinal, endpoints.account,
                row.outgoing ? endpoints.owner : endpoints.peer,
                new ImportModel.ConversationEvidence(endpoints.address, null, Boolean.FALSE),
                row.sent, row.outgoing, ImportModel.MessageKind.TEXT, body, identities, null, null,
                ByteString.of(item.encode()).sha256().hex());
        byte[] candidate;
        try {
            candidate = MergeRules.canonicalCandidateBytes(endpoints.chat, message);
        } catch (MergeRules.ProtocolException unsupportedIdentity) {
            candidate = null;
        }
        if (candidate == null) {
            distinct.add(row);
            return;
        }
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(java.nio.ByteBuffer.allocate(4).putInt(candidate.length).array());
        digest.update(candidate);
        Arrays.fill(candidate, (byte) 0);
        for (String name : names) {
            byte[] bytes = name == null ? null : name.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            digest.update(java.nio.ByteBuffer.allocate(4).putInt(bytes == null ? -1 : bytes.length).array());
            if (bytes != null) digest.update(bytes);
        }
        var key = ByteString.of(digest.digest());
        if (index.first.putIfAbsent(key, row) != null) {
            index.ambiguous.add(key);
            distinct.add(row);
        }
    }

    private static ArchiveExportException unsupported() {
        return new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_HISTORY);
    }
}