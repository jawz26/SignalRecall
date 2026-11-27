package org.signalarchiver.viewer.store;

import com.example.signalarchivereader.backup.LegacyAuthenticatedProjection;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;

/**
 * Adapts the authenticated reader's typed legacy projection to the staged
 * {@link VaultSourcePublisher.Batch} envelope. No database, no crypto, no writes here.
 *
 * <p>Associations are strict: a thread whose recipient is absent, a message whose thread
 * is absent, an attachment whose message is absent, more than one attachment per message,
 * or an attachment without a MIME is a hard {@link IOException}. Missing evidence is
 * preserved as null rather than collapsed: a {@code null} sender/recipient raw ID stays
 * null, and a raw ID whose recipient ACI is null is retained as {@code id=<n>} without
 * inventing an ACI. The source account stays unresolved.
 *
 * <p>Reported limits: attachment filename is not carried by the staged Row envelope (the
 * M3 staged schema has no name column); a message with multiple attachments is refused
 * rather than truncated; attachment MIME is required when bytes are present. Heap is
 * bounded by the reader caps (≤ 10 000 messages / threads / recipients / attachments,
 * ≤ 1 MiB per attachment, ≤ 8 MiB media total) and by {@link VaultSourcePublisher.Batch}'s
 * own aggregate text/media bounds.
 */
final class LegacyVaultRows {

    static final String FORMAT = VaultSourcePublisher.LEGACY_BACKUP;

    private LegacyVaultRows() { }

    static VaultSourcePublisher.Batch read(InputStream source, String passphrase,
            BooleanSupplier cancelled) throws IOException {
        return read(source, passphrase, cancelled, false).batch();
    }

    record Retained(VaultSourcePublisher.Batch batch,
                    com.example.signalarchivereader.backup.LegacyOwnerBinding owner,
                    Map<String, String> displayNames) {
        Retained {
            Map<String, String> bounded = new LinkedHashMap<>();
            if (displayNames != null) {
                for (Map.Entry<String, String> entry : displayNames.entrySet()) {
                    if (bounded.size() >= LegacyAuthenticatedProjection.MAX_RECIPIENTS) break;
                    if (entry.getKey() != null && entry.getValue() != null) {
                        bounded.put(entry.getKey(), entry.getValue());
                    }
                }
            }
            displayNames = Map.copyOf(bounded);
        }

        Retained(VaultSourcePublisher.Batch batch,
                com.example.signalarchivereader.backup.LegacyOwnerBinding owner) {
            this(batch, owner, Map.of());
        }
    }

    static Retained read(InputStream source, String passphrase, BooleanSupplier cancelled, boolean bindOwner)
            throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(passphrase, "passphrase");
        Objects.requireNonNull(cancelled, "cancelled");
        checkCancelled(cancelled);

        LegacyAuthenticatedProjection.Snapshot snapshot;
        com.example.signalarchivereader.backup.LegacyOwnerBinding owner = null;
        GuardedInputStream guarded = new GuardedInputStream(source, cancelled);
        try {
            if (bindOwner) {
                var verified = LegacyAuthenticatedProjection.readWithOwnerEvidence(guarded, passphrase);
                snapshot = verified.snapshot();
                owner = verified.owner();
            } else {
                snapshot = LegacyAuthenticatedProjection.read(guarded, passphrase);
            }
        } catch (IOException failure) {
            throw failure;
        } catch (RuntimeException failure) {
            throw new IOException("Legacy read rejected", failure);
        }
        checkCancelled(cancelled);
        if (snapshot == null) throw new IOException("Legacy read produced no snapshot");

        Map<Long, LegacyAuthenticatedProjection.Recipient> recipients = new LinkedHashMap<>();
        for (LegacyAuthenticatedProjection.Recipient recipient : snapshot.recipients()) {
            if (recipient == null) throw new IOException("Null recipient");
            if (recipients.put(recipient.id(), recipient) != null) {
                throw new IOException("Duplicate recipient id");
            }
        }
        Map<Long, LegacyAuthenticatedProjection.ThreadIdentity> threads = new LinkedHashMap<>();
        for (LegacyAuthenticatedProjection.ThreadIdentity thread : snapshot.threads()) {
            if (thread == null) throw new IOException("Null thread");
            if (threads.put(thread.id(), thread) != null) {
                throw new IOException("Duplicate thread id");
            }
            if (!recipients.containsKey(thread.recipientId())) {
                throw new IOException("Unsupported thread with orphan recipient");
            }
        }
        boolean sourceLocal = snapshot.databaseVersion() == 298;
        int omittedAttachments = snapshot.omittedAttachments();
        boolean attachmentsProofEligible = snapshot.databaseVersion() == 332
                && owner != null && omittedAttachments == 0;
        Map<Long, List<LegacyAuthenticatedProjection.Attachment>> attachmentsByMessage =
                new HashMap<>();
        Set<Long> attachmentIds = new HashSet<>();
        for (LegacyAuthenticatedProjection.Attachment attachment : snapshot.attachments()) {
            if (attachment == null) throw new IOException("Null attachment");
            if (!attachmentIds.add(attachment.id())) {
                throw new IOException("Duplicate attachment id");
            }
            attachmentsByMessage
                    .computeIfAbsent(attachment.messageId(), key -> new ArrayList<>(1))
                    .add(attachment);
        }
        checkCancelled(cancelled);

        List<VaultSourcePublisher.Row> rows = new ArrayList<>(snapshot.messages().size());
        Set<Long> messageIds = new HashSet<>();
        for (LegacyAuthenticatedProjection.Message message : snapshot.messages()) {
            if (message == null) throw new IOException("Null message");
            if (!messageIds.add(message.id())) throw new IOException("Duplicate message id");
            if (!threads.containsKey(message.threadId())) {
                throw new IOException("Unsupported message with orphan thread");
            }
            List<LegacyAuthenticatedProjection.Attachment> linked =
                    attachmentsByMessage.get(message.id());
            if (linked != null && linked.size() > 1) {
                if (!sourceLocal) throw new LegacyAuthenticatedProjection.StreamRequired("Message needs multiple attachments");
                omittedAttachments += linked.size() - 1;
            }
            LegacyAuthenticatedProjection.Attachment single =
                    (linked == null || linked.isEmpty()) ? null : linked.get(0);
            String mime = null;
            byte[] bytes = null;
            if (single != null) {
                mime = single.contentType();
                bytes = single.bytes();
                if (mime == null) throw new IOException("Unsupported attachment with absent MIME");
            }
            String conversationId = "thread:" + message.threadId();
            String sourceRecordId = "message:" + message.id();
            String senderEvidence = sourceLocal
                    ? Legacy298Display.evidence(message.type(), message.senderRecipientId())
                    : evidence(message.senderRecipientId(), message.senderAci());
            String recipientEvidence = evidence(
                    message.destinationRecipientId(), message.recipientAci());
            try {
                rows.add(new VaultSourcePublisher.Row(conversationId, sourceRecordId,
                        senderEvidence, recipientEvidence,
                        message.sentMillis(), message.receivedMillis(),
                        message.body(), mime, bytes, attachmentsProofEligible && (linked == null || linked.isEmpty())));
            } catch (IllegalArgumentException failure) {
                throw new IOException("Invalid legacy message shape", failure);
            }
        }
        for (Long messageId : attachmentsByMessage.keySet()) {
            if (!messageIds.contains(messageId)) {
                throw new IOException("Unsupported attachment with orphan message");
            }
        }
        checkCancelled(cancelled);

        try {
            return new Retained(new VaultSourcePublisher.Batch(FORMAT, snapshot.sourceSha256(), rows), owner,
                    sourceLocal ? localDisplayNames(recipients, threads, snapshot.groupTitles(), omittedAttachments)
                            : displayNames(recipients, threads));
        } catch (IllegalArgumentException failure) {
            throw new IOException("Invalid legacy batch", failure);
        }
    }

    private static Map<String, String> localDisplayNames(
            Map<Long, LegacyAuthenticatedProjection.Recipient> recipients,
            Map<Long, LegacyAuthenticatedProjection.ThreadIdentity> threads,
            Map<Long, String> groups, int omittedAttachments) {
        Map<String, String> names = new LinkedHashMap<>();
        names.put(Legacy298Display.OMITTED_MEDIA, Integer.toString(omittedAttachments));
        int capacity = 60 * 1024;
        for (var thread : threads.values()) {
            var recipient = recipients.get(thread.recipientId());
            String label = groups.get(thread.recipientId());
            if (label == null) label = recipient.displayName();
            String key = "v298:thread:" + thread.id();
            capacity = addLocalName(names, capacity, key, label);
        }
        for (var recipient : recipients.values()) {
            if (groups.containsKey(recipient.id())) continue;
            String key = "v298:recipient:" + recipient.id();
            capacity = addLocalName(names, capacity, key, recipient.displayName());
        }
        return names;
    }

    private static int addLocalName(Map<String, String> names, int remaining, String key, String value) {
        if (value == null || value.isBlank() || !Legacy298Display.validKey(key) || names.size() >= 1024) {
            return remaining;
        }
        int size = value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        if (size > 256 || size + key.length() > remaining) return remaining;
        names.put(key, value);
        return remaining - size - key.length();
    }

    private static Map<String, String> displayNames(
            Map<Long, LegacyAuthenticatedProjection.Recipient> recipients,
            Map<Long, LegacyAuthenticatedProjection.ThreadIdentity> threads) {
        Map<String, Integer> aciCounts = new LinkedHashMap<>();
        for (LegacyAuthenticatedProjection.Recipient recipient : recipients.values()) {
            String aci = recipient.aci();
            if (aci == null || aci.isEmpty()) continue;
            Integer prior = aciCounts.get(aci);
            if (prior == null) aciCounts.put(aci, 1);
            else if (prior < 2) aciCounts.put(aci, 2);
        }
        Map<String, String> names = new LinkedHashMap<>();
        for (LegacyAuthenticatedProjection.ThreadIdentity thread : threads.values()) {
            LegacyAuthenticatedProjection.Recipient recipient =
                    recipients.get(thread.recipientId());
            if (recipient == null) continue;
            String aci = recipient.aci();
            if (aci == null || aci.isEmpty()) continue;
            Integer count = aciCounts.get(aci);
            if (count == null || count != 1) continue;
            String name = recipient.displayName();
            if (name == null) continue;
            if (!names.containsKey(aci)
                    && names.size() >= LegacyAuthenticatedProjection.MAX_RECIPIENTS) {
                break;
            }
            names.put(aci, name);
        }
        return names;
    }

    private static String evidence(Long rawId, String aci) {
        if (rawId == null) return null;
        StringBuilder builder = new StringBuilder("id=").append(rawId);
        if (aci != null && !aci.isEmpty()) builder.append(",aci=").append(aci);
        return builder.toString();
    }

    private static void checkCancelled(BooleanSupplier cancelled) throws IOException {
        if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
            throw new IOException("Legacy import cancelled");
        }
    }

    private static final class GuardedInputStream extends FilterInputStream {
        private final BooleanSupplier cancelled;
        GuardedInputStream(InputStream source, BooleanSupplier cancelled) {
            super(source);
            this.cancelled = cancelled;
        }
        @Override public int read() throws IOException {
            checkCancelled(cancelled);
            return super.read();
        }
        @Override public int read(byte[] buffer, int offset, int length) throws IOException {
            checkCancelled(cancelled);
            return super.read(buffer, offset, length);
        }
        @Override public long skip(long count) throws IOException {
            checkCancelled(cancelled);
            return super.skip(count);
        }
        @Override public void close() { /* caller owns source */ }
    }
}
