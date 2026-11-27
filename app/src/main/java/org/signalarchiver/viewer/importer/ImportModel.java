package org.signalarchiver.viewer.importer;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/** Shared import contract. Owner B, consumer A. Proposal v2, not integrated. */
public interface ImportModel {
    int API_VERSION = 1;
    Sink begin(SourceHint hint) throws ImportException;
    interface Sink extends AutoCloseable {
        void conversation(Conversation conversation) throws ImportException;
        void message(Message message) throws ImportException;
        void attachment(AttachmentReference attachment) throws ImportException;
        void commit(AuthenticatedSource source) throws ImportException;
        @Override void close() throws ImportException;
    }
    enum Format { LEGACY_BACKUP, MODERN_ONDEVICE_BACKUP, HISTORICAL_VAULT_V1, UNKNOWN }
    enum MessageKind { TEXT, MEDIA, STICKER, REACTION, SYSTEM, UNKNOWN }
    enum Availability { PRESENT, MISSING, CORRUPT, UNKNOWN }
    enum OmissionCode { SKIPPED_FRAMES, SKIPPED_BINARY, HISTORICAL_SOURCE, UNSUPPORTED_OPTIONAL_RECORD }
    final class SourceHint {
        public final Format format;
        public final Integer formatVersion;
        public final String displayName;
        public SourceHint(Format format, Integer formatVersion, String displayName) {
            this.format = Objects.requireNonNull(format, "format");
            this.formatVersion = formatVersion;
            this.displayName = displayName;
        }
    }
    final class Omission {
        public final OmissionCode code;
        public final Long count;
        public final String detail;
        public Omission(OmissionCode code, Long count, String detail) {
            this.code = Objects.requireNonNull(code, "code");
            this.count = count;
            this.detail = detail;
        }
    }
    final class AuthenticatedSource {
        public final Format format;
        public final Integer formatVersion;
        public final String contentIdentity;
        public final String identityScheme;
        public final String accountEvidence;
        public final Long recordCount;
        public final List<Omission> omissions;
        public final String readerImplementationId;
        public AuthenticatedSource(Format format, Integer formatVersion, String contentIdentity,
                String identityScheme, String accountEvidence, Long recordCount,
                List<Omission> omissions, String readerImplementationId) {
            this.format = Objects.requireNonNull(format, "format");
            this.formatVersion = Objects.requireNonNull(formatVersion, "formatVersion");
            this.contentIdentity = Objects.requireNonNull(contentIdentity, "contentIdentity");
            this.identityScheme = Objects.requireNonNull(identityScheme, "identityScheme");
            this.accountEvidence = accountEvidence;
            this.recordCount = recordCount;
            this.omissions = omissions == null ? Collections.<Omission>emptyList()
                    : Collections.unmodifiableList(new ArrayList<Omission>(omissions));
            this.readerImplementationId = readerImplementationId;
        }
    }
    final class Conversation {
        public final String sourceLocalId;
        public final String canonicalAccount;
        public final List<String> canonicalParticipants;
        public final Boolean group;
        public final String canonicalConversationId;
        public final String title;
        public Conversation(String sourceLocalId, String canonicalAccount,
                List<String> canonicalParticipants, Boolean group,
                String canonicalConversationId, String title) {
            this.sourceLocalId = Objects.requireNonNull(sourceLocalId, "sourceLocalId");
            this.canonicalAccount = canonicalAccount;
            this.canonicalParticipants = canonicalParticipants == null ? null
                    : Collections.unmodifiableList(new ArrayList<String>(canonicalParticipants));
            this.group = group;
            this.canonicalConversationId = canonicalConversationId;
            this.title = title;
        }
    }
    final class ConversationEvidence {
        public final String canonicalConversationId;
        public final List<String> canonicalParticipants;
        public final Boolean group;
        public ConversationEvidence(String canonicalConversationId,
                List<String> canonicalParticipants, Boolean group) {
            this.canonicalConversationId = canonicalConversationId;
            this.canonicalParticipants = canonicalParticipants == null ? null
                    : Collections.unmodifiableList(new ArrayList<String>(canonicalParticipants));
            this.group = group;
        }
    }
    final class AttachmentIdentity {
        public final String attachmentId;
        public final String contentHash;
        public final Long sizeBytes;
        public final String mimeType;
        public AttachmentIdentity(String attachmentId, String contentHash,
                Long sizeBytes, String mimeType) {
            this.attachmentId = Objects.requireNonNull(attachmentId, "attachmentId");
            this.contentHash = contentHash; // null = unavailable or unverified
            this.sizeBytes = sizeBytes;
            this.mimeType = mimeType;
        }
    }
    final class AttachmentReference {
        public final String attachmentId;
        public final String contentHash;
        public final Long sizeBytes;
        public final String mimeType;
        public final Availability availability;
        public AttachmentReference(String attachmentId, String contentHash,
                Long sizeBytes, String mimeType, Availability availability) {
            this.attachmentId = Objects.requireNonNull(attachmentId, "attachmentId");
            this.contentHash = contentHash; // null = unavailable or unverified
            this.sizeBytes = sizeBytes;
            this.mimeType = mimeType;
            this.availability = Objects.requireNonNull(availability, "availability");
        }
    }
    final class Message {
        public final String sourceLocalConversationId;
        public final String sourceLocalRecordId;
        public final String account;
        public final String author;
        public final ConversationEvidence conversationEvidence;
        public final Long sentMillis;
        public final Boolean outgoing;
        public final MessageKind kind;
        public final String body;
        public final List<AttachmentIdentity> attachments;
        public final String verifiedEventNamespace;
        public final String verifiedEventId;
        public final String rawSourceRecordDigest;
        public Message(String sourceLocalConversationId, String sourceLocalRecordId,
                String account, String author, ConversationEvidence conversationEvidence,
                Long sentMillis, Boolean outgoing, MessageKind kind, String body,
                List<AttachmentIdentity> attachments, String verifiedEventNamespace,
                String verifiedEventId, String rawSourceRecordDigest) {
            this.sourceLocalConversationId = Objects.requireNonNull(sourceLocalConversationId, "sourceLocalConversationId");
            this.sourceLocalRecordId = Objects.requireNonNull(sourceLocalRecordId, "sourceLocalRecordId");
            this.account = account;
            this.author = author;
            this.conversationEvidence = conversationEvidence;
            this.sentMillis = sentMillis;
            this.outgoing = outgoing;
            this.kind = Objects.requireNonNull(kind, "kind");
            this.body = body;
            this.attachments = attachments == null ? null
                    : Collections.unmodifiableList(new ArrayList<AttachmentIdentity>(attachments));
            this.verifiedEventNamespace = verifiedEventNamespace;
            this.verifiedEventId = verifiedEventId;
            this.rawSourceRecordDigest = Objects.requireNonNull(rawSourceRecordDigest, "rawSourceRecordDigest");
        }
    }
    final class ImportException extends Exception {
        public enum Reason { PROTOCOL, LIMIT, CONFLICT, STORAGE, UNSUPPORTED, CLOSED }
        public final Reason reason;
        public ImportException(Reason reason, String message, Throwable cause) {
            super(message, cause);
            this.reason = Objects.requireNonNull(reason, "reason");
        }
    }
}
