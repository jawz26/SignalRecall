package org.signalarchiver.viewer.importer.readers;

import org.signal.archive.proto.BackupInfo;
import org.signal.archive.proto.Contact;
import org.signal.archive.proto.Frame;
import org.signalarchiver.viewer.importer.ModernSnapshotLayout;
import org.signalarchiver.viewer.store.VaultSourcePublisher;

import org.signalarchiver.backup.ExportEvidence;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Projects one modern on-device snapshot onto the vault source DTO.
 *
 * <p>Scope is deliberately narrow: the direct 1:1 signal-backup standard text subset of the
 * vetted synthetic fixture. Record retention only; no account resolution, no conversation
 * merge, no network media fallback, no whole-backup parser changes.
 *
 * <p>The read body is delegated to the accepted {@link ModernDocumentImport} orchestration,
 * which authenticates the complete encrypted main before any frame consumer runs. Frames are
 * decoded here with the pinned Signal Wire adapters. Attachment bytes are materialized only
 * from backed shared-media child entries, bounded, HMAC-verified, AES-CBC decrypted and then
 * matched against the locator's expected plaintext hash before the trimmed bytes are staged.
 *
 * <p>Frame ordinal: every decoded frame after the header, in authenticated stream order,
 * increments a counter. A chat item's {@code sourceRecordId} is {@code "item:" + ordinal};
 * that number is stable for a given source and cannot be forged without breaking the stream MAC.
 */
public final class ModernVaultRows {
    public static final class NeedsViewerProjection extends IOException {
        NeedsViewerProjection(Throwable cause) { super("Extended backup records", cause); }
    }

    /** Batch format tag for the direct modern on-device 1:1 text subset. */
    public static final String MODERN_ONDEVICE_BACKUP = VaultSourcePublisher.MODERN_ONDEVICE_BACKUP;

    private static final int MAX_ROWS = 10_000;
    private static final int MAX_EVIDENCE_FRAME_BYTES = 256 * 1024;
    static final int MAX_ATTACHMENT_BYTES = 1 << 20;
    private static final long MAX_TOTAL_ATTACHMENT_BYTES = 8L << 20;
    private static final int MAX_ENCRYPTED_ATTACHMENT_BYTES = 2 << 20;
    private static final int MEDIA_KEY_LENGTH = 64;
    private static final int BLOCK_LENGTH = 16;
    private static final int MAC_LENGTH = 32;
    private static final int IV_LENGTH = 16;
    private static final String SOURCE_RECORD_PREFIX = "item:";
    private static final String SELF_EVIDENCE_PREFIX = "self:source:";
    private static final String OPAQUE_RECIPIENT_PREFIX = "recipient:";

    private ModernVaultRows() {
    }

    /**
     * Authenticates the snapshot and returns its retained 1:1 text records.
     *
     * @throws IOException if the snapshot cannot be authenticated, a frame is outside the
     *                     supported subset, validation fails, a bound is exceeded, or the
     *                     work is cancelled
     */
    public static VaultSourcePublisher.Batch read(ModernSnapshotLayout.Snapshot snapshot,
                                                  char[] recoveryKey, Path spoolDir,
                                                  BooleanSupplier cancelled) throws IOException {
        return readWithBinding(snapshot, recoveryKey, spoolDir, cancelled).batch();
    }

    public record VerifiedBatch(VaultSourcePublisher.Batch batch, byte[] backupId,
                                ExportEvidence.Selected exportEvidence,
                                Map<String, String> displayNames) {
        public VerifiedBatch(VaultSourcePublisher.Batch batch, byte[] backupId) {
            this(batch, backupId, null, Collections.emptyMap());
        }
        public VerifiedBatch(VaultSourcePublisher.Batch batch, byte[] backupId,
                             ExportEvidence.Selected exportEvidence) {
            this(batch, backupId, exportEvidence, Collections.emptyMap());
        }
        public VerifiedBatch {
            backupId = backupId.clone();
            displayNames = displayNames == null
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(new HashMap<>(displayNames));
        }
        @Override public byte[] backupId() { return backupId.clone(); }
    }

    public static VerifiedBatch readWithBinding(ModernSnapshotLayout.Snapshot snapshot,
                                                 char[] recoveryKey, Path spoolDir,
                                                 BooleanSupplier cancelled) throws IOException {
        Objects.requireNonNull(snapshot, "snapshot");
        Objects.requireNonNull(spoolDir, "spoolDir");
        if (recoveryKey == null) throw new IOException("Missing recovery key");
        checkCancelled(cancelled);

        final Staging staging = new Staging(snapshot.sharedMedia(), cancelled);
        try {
            final ModernDocumentImport.AuthenticatedMain result;
            try {
                result = ModernDocumentImport.read(snapshot, recoveryKey, spoolDir, staging, cancelled);
            } catch (ModernEncryptedStream.StreamException e) {
                if (e.reason == ModernEncryptedStream.Reason.CONSUMER) {
                    throw new NeedsViewerProjection(e);
                }
                throw new IOException("Authenticated modern main failed", e);
            }
            checkCancelled(cancelled);
            return staging.finish(result);
        } finally {
            staging.wipe();
        }
    }

    private static final int MAX_DISPLAY_NAMES = 1024;
    private static final int MAX_DISPLAY_NAME_UTF8_BYTES = 256;

    public static String contactDisplayName(Contact contact) {
        if (contact == null) return null;

        String nickname = combineNameParts(
                contact.nickname == null ? null : contact.nickname.given,
                contact.nickname == null ? null : contact.nickname.family);
        if (nickname != null) {
            String sanitizedNickname = sanitizeDisplayName(nickname);
            if (sanitizedNickname != null) return sanitizedNickname;
        }

        String system = combineNameParts(contact.systemGivenName, contact.systemFamilyName);
        if (system != null) {
            String sanitizedSystem = sanitizeDisplayName(system);
            if (sanitizedSystem != null) return sanitizedSystem;
        }

        String profile = combineNameParts(contact.profileGivenName, contact.profileFamilyName);
        if (profile != null) {
            String sanitizedProfile = sanitizeDisplayName(profile);
            if (sanitizedProfile != null) return sanitizedProfile;
        }

        return null;
    }

    private static String combineNameParts(String given, String family) {
        String g = given == null ? "" : given;
        String f = family == null ? "" : family;
        if (g.isEmpty() && f.isEmpty()) return null;
        if (g.isEmpty()) return f;
        if (f.isEmpty()) return g;
        return g + " " + f;
    }

    static String sanitizeDisplayName(String raw) {
        if (raw == null) return null;
        StringBuilder cleaned = new StringBuilder(raw.length());
        boolean pendingSpace = false;
        for (int offset = 0; offset < raw.length();) {
            int codePoint = raw.codePointAt(offset);
            offset += Character.charCount(codePoint);
            int type = Character.getType(codePoint);
            if (Character.isISOControl(codePoint)
                    || type == Character.FORMAT
                    || type == Character.SURROGATE
                    || type == Character.UNASSIGNED
                    || type == Character.PRIVATE_USE
                    || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR) {
                return null;
            }
            if (Character.isWhitespace(codePoint) || Character.isSpaceChar(codePoint)) {
                if (cleaned.length() > 0) pendingSpace = true;
                continue;
            }
            if (pendingSpace) {
                cleaned.append(' ');
                pendingSpace = false;
            }
            cleaned.appendCodePoint(codePoint);
        }
        if (cleaned.length() == 0) return null;
        String value = cleaned.toString();
        if (value.getBytes(StandardCharsets.UTF_8).length > MAX_DISPLAY_NAME_UTF8_BYTES) {
            return null;
        }
        return value;
    }

    private static final class ChatInfo {
        final long peerId;
        final String peerEvidence;

        ChatInfo(long peerId, String peerEvidence) {
            this.peerId = peerId;
            this.peerEvidence = peerEvidence;
        }
    }

    /** Staged fields only; a Row is built after the authenticated read succeeds. */
    private static final class Observed {
        final String conversationId;
        final String sourceRecordId;
        final boolean outgoing;
        final String peerEvidence;
        final long sentMillis;
        final long receivedMillis;
        final String body;
        final String attachmentMime;
        final byte[] attachment;
        final boolean attachmentsKnownEmptyCandidate;

        Observed(String conversationId, String sourceRecordId, boolean outgoing, String peerEvidence,
                 long sentMillis, long receivedMillis, String body, String attachmentMime,
                 byte[] attachment, boolean attachmentsKnownEmptyCandidate) {
            this.conversationId = conversationId;
            this.sourceRecordId = sourceRecordId;
            this.outgoing = outgoing;
            this.peerEvidence = peerEvidence;
            this.sentMillis = sentMillis;
            this.receivedMillis = receivedMillis;
            this.body = body;
            this.attachmentMime = attachmentMime;
            this.attachment = attachment;
            this.attachmentsKnownEmptyCandidate = attachmentsKnownEmptyCandidate;
        }
    }

    static final class Staging implements ModernEncryptedStream.Consumer {
        private final ModernSnapshotLayout.Entry sharedMedia;
        private final BooleanSupplier cancelled;
        private final List<Observed> observed = new ArrayList<>();
        private final Set<Long> recipientIds = new HashSet<>();
        private final Map<Long, String> evidenceByRecipient = new HashMap<>();
        private final Map<Long, ChatInfo> chats = new HashMap<>();
        private final Map<Long, String> contactAciByRecipient = new HashMap<>();
        private final Map<String, String> candidateDisplayNames = new HashMap<>();
        private final Set<String> referencedContactAcis = new HashSet<>();
        private boolean displayNamesOmitted;
        // Bounded transient references to authenticated frames. Only the selected projection leaves staging.
        private final List<Frame> evidenceFrames = new ArrayList<>();
        private BackupInfo evidenceHeader;
        private int evidenceFrameBytes;
        private boolean evidenceBoundExceeded;
        private boolean headerSeen;
        private boolean accountSeen;
        private int frameOrdinal;
        private int selfCount;
        private long selfRecipientId = -1L;
        private long totalAttachmentBytes;

        Staging(ModernSnapshotLayout.Entry sharedMedia, BooleanSupplier cancelled) {
            this.sharedMedia = sharedMedia;
            this.cancelled = cancelled;
        }

        @Override
        public void onBackupInfo(byte[] bytes) throws ModernEncryptedStream.StreamException {
            if (headerSeen) throw fail("duplicate header");
            if (bytes == null) throw fail("missing header");
            try {
                BackupInfo decoded = BackupInfo.ADAPTER.decode(bytes);
                if (decoded.version != 1) {
                    throw fail("unsupported header version");
                }
                evidenceHeader = decoded;
            } catch (IOException e) {
                throw fail("malformed header", e);
            }
            headerSeen = true;
        }

        @Override
        public void onFrame(byte[] bytes) throws ModernEncryptedStream.StreamException {
            checkCancelled();
            if (!headerSeen) throw fail("missing header");
            if (bytes == null) throw fail("missing frame");
            final Frame frame;
            try {
                frame = Frame.ADAPTER.decode(bytes);
            } catch (IOException e) {
                throw fail("malformed frame", e);
            }

            acceptFrame(frame, bytes.length, false, null);
        }

        void acceptFrame(Frame frame, int frameSize, boolean useVerifiedMedia, byte[] verifiedMedia)
                throws ModernEncryptedStream.StreamException {
            checkCancelled();
            if (!headerSeen) throw fail("missing header");
            int known = 0;
            if (frame.account != null) known++;
            if (frame.recipient != null) known++;
            if (frame.chat != null) known++;
            if (frame.chatItem != null) known++;
            if (known != 1) throw fail("unsupported frame");

            if (frameOrdinal == 0) {
                if (frame.account == null) throw fail("account data must be first");
                accountSeen = true;
            } else if (frame.account != null) {
                throw fail("duplicate account data");
            }

            if (frame.account != null) {
                // Presence and ordering only; no account identity is read or claimed.
            } else if (frame.recipient != null) {
                acceptRecipient(frame.recipient.id,
                        frame.recipient.self != null,
                        frame.recipient.contact,
                        frame.recipient.contact != null && frame.recipient.contact.aci != null
                                ? frame.recipient.contact.aci.toByteArray() : null);
            } else if (frame.chat != null) {
                acceptChat(frame.chat.id, frame.chat.recipientId);
            } else {
                var item = frame.chatItem;
                var standard = item.standardMessage;
                boolean simpleTextProofCandidate = frame.unknownFields().size() == 0
                        && item.unknownFields().size() == 0
                        && item.revisions.isEmpty()
                        && standard != null
                        && standard.text != null
                        && standard.text.unknownFields().size() == 0
                        && standard.text.bodyRanges.isEmpty()
                        && standard.attachments.isEmpty()
                        && standard.longText == null
                        && standard.linkPreview.isEmpty()
                        && standard.quote == null
                        && standard.unknownFields().size() == 0;
                acceptItem(item.chatId, item.authorId,
                        item.outgoing != null, item.incoming != null,
                        item.outgoing != null ? item.outgoing.dateReceived : -1L,
                        item.incoming != null ? item.incoming.dateReceived : -1L,
                        item.dateSent, item.standardMessage, useVerifiedMedia, verifiedMedia, simpleTextProofCandidate);
            }
            if (!evidenceBoundExceeded) {
                if (frameSize > MAX_EVIDENCE_FRAME_BYTES - evidenceFrameBytes
                        || evidenceFrames.size() == MAX_ROWS + 4) {
                    evidenceFrames.clear();
                    evidenceHeader = null;
                    evidenceBoundExceeded = true;
                } else {
                    evidenceFrameBytes += frameSize;
                    evidenceFrames.add(frame);
                }
            }
            frameOrdinal++;
        }

        private void acceptRecipient(long id, boolean isSelf, Contact contact, byte[] aci)
                throws ModernEncryptedStream.StreamException {
            if (id <= 0L) throw fail("invalid recipient id");
            if (!recipientIds.add(id)) throw fail("duplicate recipient id");
            if (isSelf) {
                selfCount++;
                if (selfCount != 1) throw fail("duplicate source self");
                selfRecipientId = id;
                return;
            }
            if (contact == null || aci == null) throw fail("unsupported or unidentified recipient");
            final String displayName = contactDisplayName(contact);
            try {
                if (aci.length != 16) throw fail("invalid recipient identifier");
                final String canonical;
                try {
                    canonical = canonicalUuid(aci);
                } catch (IOException e) {
                    throw fail("invalid recipient identifier", e);
                }
                evidenceByRecipient.put(id, OPAQUE_RECIPIENT_PREFIX + id + ",aci=" + canonical);
                contactAciByRecipient.put(id, canonical);
                rememberDisplayName(canonical, displayName);
            } finally {
                ModernVaultRows.wipe(aci);
            }
        }

        private void rememberDisplayName(String aci, String displayName) {
            if (displayName == null || displayNamesOmitted) return;
            if (candidateDisplayNames.containsKey(aci)) {
                String existing = candidateDisplayNames.get(aci);
                if (existing != null && !existing.equals(displayName)) {
                    candidateDisplayNames.put(aci, null);
                }
                return;
            }
            if (candidateDisplayNames.size() >= MAX_DISPLAY_NAMES) {
                displayNamesOmitted = true;
                candidateDisplayNames.clear();
                return;
            }
            candidateDisplayNames.put(aci, displayName);
        }

        private void acceptChat(long chatId, long peerId) throws ModernEncryptedStream.StreamException {
            if (chatId <= 0L || peerId <= 0L) throw fail("invalid chat id");
            if (selfCount != 1) throw fail("source self not declared");
            if (chats.containsKey(chatId)) throw fail("duplicate chat id");
            if (!recipientIds.contains(peerId)) throw fail("undeclared chat recipient");
            if (peerId == selfRecipientId) throw fail("unsupported self conversation");
            String peerEvidence = evidenceByRecipient.get(peerId);
            if (peerEvidence == null) peerEvidence = OPAQUE_RECIPIENT_PREFIX + peerId;
            String peerAci = contactAciByRecipient.get(peerId);
            if (peerAci == null) throw fail("unidentified chat recipient");
            referencedContactAcis.add(peerAci);
            chats.put(chatId, new ChatInfo(peerId, peerEvidence));
        }

        private void acceptItem(long chatId, long authorId, boolean outgoing, boolean incoming,
                                long outgoingReceived, long incomingReceived, long sent,
                                Object standardMessage, boolean useVerifiedMedia, byte[] verifiedMedia,
                                boolean simpleTextProofCandidate)
                throws ModernEncryptedStream.StreamException {
            if (chatId <= 0L || authorId <= 0L) throw fail("invalid chat item");
            ChatInfo chat = chats.get(chatId);
            if (chat == null) throw fail("undeclared chat");
            if (!recipientIds.contains(authorId)) throw fail("undeclared author");
            if (outgoing == incoming) throw fail("unsupported message direction");
            if (standardMessage == null) throw fail("unsupported chat item");
            long received = outgoing ? outgoingReceived : incomingReceived;
            if (sent < 0L || received < 0L) throw fail("invalid message times");
            if (outgoing) {
                if (authorId != selfRecipientId) throw fail("outgoing author is not source self");
            } else {
                if (authorId != chat.peerId) throw fail("incoming author is not conversation peer");
            }

            var message = (org.signal.archive.proto.StandardMessage) standardMessage;
            if (message.attachments != null && message.attachments.size() > 1) {
                throw fail("multiple attachments");
            }
            String mime = null;
            byte[] attachment = null;
            if (message.attachments != null && message.attachments.size() == 1) {
                var pointer = message.attachments.get(0).pointer;
                if (pointer == null || pointer.locatorInfo == null
                        || pointer.contentType == null || pointer.contentType.isEmpty()) {
                    throw fail("invalid attachment");
                }
                var locator = pointer.locatorInfo;
                if (locator.localKey == null || locator.plaintextHash == null) {
                    throw fail("invalid attachment locator");
                }
                int size = locator.size;
                if (size < 0 || size > MAX_ATTACHMENT_BYTES) throw fail("attachment too large");
                if (totalAttachmentBytes + (long) size > MAX_TOTAL_ATTACHMENT_BYTES) {
                    throw fail("attachment total too large");
                }
                if (useVerifiedMedia) {
                    if (verifiedMedia == null || verifiedMedia.length != size) {
                        throw fail("attachment unavailable to compact projection");
                    }
                    attachment = verifiedMedia.clone();
                } else {
                    byte[] key = locator.localKey.toByteArray();
                    byte[] expected = locator.plaintextHash.toByteArray();
                    try {
                        attachment = materialize(sharedMedia, key, expected, size, cancelled);
                    } catch (IOException e) {
                        throw fail("attachment unreadable", e);
                    } catch (GeneralSecurityException e) {
                        throw fail("attachment unauthenticated", e);
                    } finally {
                        ModernVaultRows.wipe(key);
                        ModernVaultRows.wipe(expected);
                    }
                }
                totalAttachmentBytes += size;
                mime = pointer.contentType;
            }

            if (observed.size() >= MAX_ROWS) throw fail("too many rows");
            String body = message.text != null ? message.text.body : null;
            observed.add(new Observed("chat:" + chatId, SOURCE_RECORD_PREFIX + frameOrdinal,
                    outgoing, chat.peerEvidence, sent, received, body, mime, attachment,
                    simpleTextProofCandidate && attachment == null && mime == null));
        }

        boolean exceededExportEvidenceBudget() { return evidenceBoundExceeded; }

        VerifiedBatch finish(ModernDocumentImport.AuthenticatedMain main) throws IOException {
            String digest = main.sourceSha256();
            if (digest == null || digest.isEmpty()) throw new IOException("Missing authenticated digest");
            byte[] backupId = main.backupId();
            boolean authenticatedBackupId = backupId != null && backupId.length == 16;
            return new VerifiedBatch(build(digest, authenticatedBackupId), backupId, exportEvidence(digest), displayNames());
        }

        VaultSourcePublisher.Batch build(String digest) throws IOException {
            return build(digest, false);
        }

        private VaultSourcePublisher.Batch build(String digest, boolean allowEmptyAttachmentProof) throws IOException {
            if (!headerSeen) throw new IOException("Missing authenticated header");
            if (!accountSeen) throw new IOException("Missing account data");
            if (selfCount != 1) throw new IOException("Source self is not unique");
            String selfEvidence = SELF_EVIDENCE_PREFIX + digest + ":recipient:" + selfRecipientId;
            List<VaultSourcePublisher.Row> rows = new ArrayList<>(observed.size());
            for (Observed item : observed) {
                String sender = item.outgoing ? selfEvidence : item.peerEvidence;
                String recipient = item.outgoing ? item.peerEvidence : selfEvidence;
                rows.add(new VaultSourcePublisher.Row(item.conversationId, item.sourceRecordId,
                        sender, recipient, item.sentMillis, item.receivedMillis, item.body,
                        item.attachmentMime, item.attachment,
                        allowEmptyAttachmentProof && item.attachmentsKnownEmptyCandidate));
            }
            return new VaultSourcePublisher.Batch(MODERN_ONDEVICE_BACKUP, digest,
                    Collections.unmodifiableList(rows));
        }

        Map<String, String> displayNames() {
            if (displayNamesOmitted || candidateDisplayNames.isEmpty()
                    || referencedContactAcis.isEmpty()) {
                return Collections.emptyMap();
            }
            List<String> referenced = new ArrayList<>(referencedContactAcis);
            Collections.sort(referenced);
            Map<String, String> selected = new HashMap<>();
            for (String aci : referenced) {
                if (selected.size() >= MAX_DISPLAY_NAMES) break;
                String displayName = candidateDisplayNames.get(aci);
                if (displayName != null) selected.put(aci, displayName);
            }
            if (selected.isEmpty()) return Collections.emptyMap();
            return Collections.unmodifiableMap(selected);
        }

        ExportEvidence.Selected exportEvidence(String digest) {
            if (evidenceBoundExceeded || observed.isEmpty()) return null;
            ExportEvidence.Result evidence = ExportEvidence.project(digest, evidenceHeader, evidenceFrames);
            return evidence instanceof ExportEvidence.Selected selected ? selected : null;
        }

        void wipe() {
            evidenceFrames.clear();
            evidenceHeader = null;
            candidateDisplayNames.clear();
            contactAciByRecipient.clear();
            referencedContactAcis.clear();
            displayNamesOmitted = true;
            for (Observed item : observed) {
                if (item.attachment != null) Arrays.fill(item.attachment, (byte) 0);
            }
            observed.clear();
        }

        private void checkCancelled() throws ModernEncryptedStream.StreamException {
            if (cancelled != null && cancelled.getAsBoolean()) throw fail("cancelled");
        }
    }

    /**
     * Finds the backed shared-media entry for a derived local name. Only provider-returned
     * children are inspected: the direct child first, then at most one two-hex prefix
     * directory, because the upstream layout nests media that way. No path is synthesized.
     */
    static DocumentTreeEntries findFile(ModernSnapshotLayout.Entry sharedMedia, String name)
            throws IOException {
        DocumentTreeEntries entry = findOptionalFile(sharedMedia, name);
        if (entry == null) throw new IOException("Attachment missing");
        return entry;
    }

    static DocumentTreeEntries findOptionalFile(ModernSnapshotLayout.Entry sharedMedia, String name)
            throws IOException {
        if (sharedMedia == null || !sharedMedia.directory()) {
            throw new IOException("Shared media unavailable");
        }
        DocumentTreeEntries direct = findFileChild(sharedMedia, name);
        if (direct != null) return direct;
        if (name.length() < 2) throw new IOException("Attachment missing");
        String prefix = name.substring(0, 2);
        for (ModernSnapshotLayout.Entry child : sharedMedia.children()) {
            if (child.directory() && prefix.equals(child.name())) {
                DocumentTreeEntries nested = findFileChild(child, name);
                if (nested != null) return nested;
            }
        }
        return null;
    }

    private static DocumentTreeEntries findFileChild(ModernSnapshotLayout.Entry directory, String name)
            throws IOException {
        for (ModernSnapshotLayout.Entry child : directory.children()) {
            if (!child.directory() && name.equals(child.name())) {
                if (!(child instanceof DocumentTreeEntries)) {
                    throw new IOException("Attachment entry not from document tree");
                }
                return (DocumentTreeEntries) child;
            }
        }
        return null;
    }

    private static byte[] materialize(ModernSnapshotLayout.Entry sharedMedia, byte[] key,
                                      byte[] expected, int size, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (key == null || key.length != MEDIA_KEY_LENGTH) throw new IOException("Invalid media key");
        if (expected == null || expected.length != 32) throw new IOException("Invalid media hash");
        if (size < 0 || size > MAX_ATTACHMENT_BYTES) throw new IOException("Attachment too large");
        checkCancelled(cancelled);

        DocumentTreeEntries entry = findFile(sharedMedia, mediaName(key, expected));
        final byte[] blob;
        try (InputStream in = entry.open()) {
            blob = readBounded(in, MAX_ENCRYPTED_ATTACHMENT_BYTES, cancelled);
        }
        try {
            return decodeMedia(blob, key, expected, size);
        } finally {
            wipe(blob);
        }
    }

    static byte[] decodeMedia(byte[] blob, byte[] key, byte[] expected, int size)
            throws IOException, GeneralSecurityException {
        if (key == null || key.length != MEDIA_KEY_LENGTH) throw new IOException("Invalid media key");
        if (expected == null || expected.length != 32) throw new IOException("Invalid media hash");
        if (size < 0 || size > MAX_ATTACHMENT_BYTES) throw new IOException("Attachment too large");
        if (blob == null || blob.length > MAX_ENCRYPTED_ATTACHMENT_BYTES) {
            throw new IOException("Attachment too large");
        }

        long signalPaddedSize = size == 0 ? 541L :
                Math.max(541L, (long) Math.floor(
                        Math.pow(1.05, Math.ceil(Math.log(size) / Math.log(1.05)))));
        if (signalPaddedSize > Integer.MAX_VALUE) throw new IOException("Attachment too large");

        if (blob.length < IV_LENGTH + BLOCK_LENGTH + MAC_LENGTH) {
            throw new IOException("Attachment truncated");
        }
        int cipherLength = blob.length - IV_LENGTH - MAC_LENGTH;
        if (cipherLength % BLOCK_LENGTH != 0) throw new IOException("Attachment misaligned");

        byte[] padded = null;
        byte[] prefix = null;
        byte[] actual = null;
        try {
            verifyMediaMac(blob, key);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, 0, 32, "AES"),
                    new IvParameterSpec(blob, 0, IV_LENGTH));
            padded = cipher.doFinal(blob, IV_LENGTH, cipherLength);

            if (padded.length != signalPaddedSize) {
                throw new IOException("Attachment size mismatch");
            }
            for (int i = size; i < padded.length; i++) {
                if (padded[i] != 0) throw new IOException("Attachment size mismatch");
            }

            prefix = Arrays.copyOf(padded, size);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(prefix);
            actual = digest.digest();
            if (!MessageDigest.isEqual(actual, expected)) {
                throw new IOException("Attachment unauthenticated");
            }

            byte[] result = prefix;
            prefix = null;
            return result;
        } finally {
            wipe(padded);
            wipe(prefix);
            wipe(actual);
        }
    }

    private static void verifyMediaMac(byte[] blob, byte[] key)
            throws GeneralSecurityException, IOException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, 32, 32, "HmacSHA256"));
        mac.update(blob, 0, blob.length - MAC_LENGTH);
        byte[] actual = mac.doFinal();
        try {
            if (!MessageDigest.isEqual(actual,
                    Arrays.copyOfRange(blob, blob.length - MAC_LENGTH, blob.length))) {
                throw new IOException("Attachment unauthenticated");
            }
        } finally {
            wipe(actual);
        }
    }

    /** Upstream local name: hex(SHA-256(expectedPlaintextHash || localKey)). */
    static String mediaName(byte[] key, byte[] expected) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(expected);
        byte[] name = digest.digest(key);
        try {
            return toHex(name);
        } finally {
            wipe(name);
        }
    }

    private static byte[] readBounded(InputStream in, int max, BooleanSupplier cancelled)
            throws IOException {
        byte[] buffer = new byte[Math.min(max, 8192)];
        byte[] chunk = new byte[8192];
        int size = 0;
        try {
            while (true) {
                checkCancelled(cancelled);
                int room = max + 1 - size;
                if (room <= 0) throw new IOException("Attachment too large");
                int want = Math.min(chunk.length, room);
                int read = in.read(chunk, 0, want);
                if (read < 0) break;
                if (read == 0) {
                    int one = in.read();
                    if (one < 0) break;
                    chunk[0] = (byte) one;
                    read = 1;
                }
                if (size + read > buffer.length) {
                    int grownSize = Math.min(max + 1, Math.max(buffer.length * 2, size + read));
                    byte[] grown = new byte[grownSize];
                    System.arraycopy(buffer, 0, grown, 0, size);
                    wipe(buffer);
                    buffer = grown;
                }
                System.arraycopy(chunk, 0, buffer, size, read);
                size += read;
                if (size > max) throw new IOException("Attachment too large");
            }
            byte[] result = new byte[size];
            System.arraycopy(buffer, 0, result, 0, size);
            return result;
        } catch (IOException e) {
            wipe(buffer);
            throw e;
        } finally {
            wipe(chunk);
            wipe(buffer);
        }
    }

    private static String canonicalUuid(byte[] aci) throws IOException {
        if (aci == null || aci.length != 16) throw new IOException("Invalid recipient identifier");
        char[] hex = "0123456789abcdef".toCharArray();
        StringBuilder out = new StringBuilder(36);
        for (int i = 0; i < aci.length; i++) {
            if (i == 4 || i == 6 || i == 8 || i == 10) out.append('-');
            int value = aci[i] & 0xff;
            out.append(hex[value >>> 4]).append(hex[value & 0x0f]);
        }
        return out.toString();
    }

    private static String toHex(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            out[i * 2] = hex[value >>> 4];
            out[i * 2 + 1] = hex[value & 0x0f];
        }
        return new String(out);
    }

    private static void checkCancelled(BooleanSupplier cancelled) throws IOException {
        if (cancelled != null && cancelled.getAsBoolean()) throw new IOException("Cancelled");
    }

    private static ModernEncryptedStream.StreamException fail(String message) {
        return fail(message, null);
    }

    private static ModernEncryptedStream.StreamException fail(String message, Throwable cause) {
        return new ModernEncryptedStream.StreamException(
                ModernEncryptedStream.Reason.CONSUMER, message, cause);
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }
}
