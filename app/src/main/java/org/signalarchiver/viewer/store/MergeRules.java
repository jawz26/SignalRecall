package org.signalarchiver.viewer.store;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import org.signalarchiver.viewer.importer.ImportModel;

/** Candidate bytes are sensitive. VaultImportStore MUST HMAC before indexing;
 * full tuples stay encrypted. Readers establish authenticity and identity.
 * Local identifiers, reader IDs and raw record digests never match sources. */
public final class MergeRules {
    public static final int CANDIDATE_VERSION = 1;
    public static final int MAX_FIELD_BYTES = 512 * 1024;
    public static final int MAX_ATTACHMENTS = 1024;
    public static final int MAX_CANDIDATE_BYTES = 8 * 1024 * 1024;
    public static final int MAX_PARTICIPANTS = 1024;
    private MergeRules() { }

    public static final class ProtocolException extends IllegalArgumentException {
        public ProtocolException(String message) { super(message); }
    }
    public enum Decision { NEW, ATTACH, DISTINCT }
    public static final class MergePlan {
        public final Decision decision;
        public final String existingLogicalToken;
        MergePlan(Decision decision, String existingLogicalToken) {
            this.decision = decision;
            this.existingLogicalToken = existingLogicalToken;
        }
    }
    /** Caller passes one entry per distinct logical token, never per origin. */
    public static final class ExistingCandidate {
        private final byte[] candidateBytes;
        public final String logicalToken;
        public final int contributingSources;
        public final int maxOccurrencesPerSource;
        public ExistingCandidate(byte[] candidateBytes, String logicalToken,
                int contributingSources, int maxOccurrencesPerSource) {
            if (candidateBytes == null || candidateBytes.length == 0) throw new IllegalArgumentException("candidate");
            if (candidateBytes.length > MAX_CANDIDATE_BYTES) throw new IllegalArgumentException("candidate bound");
            if (contributingSources < 1 || maxOccurrencesPerSource < 1) throw new IllegalArgumentException("cardinality");
            this.candidateBytes = Arrays.copyOf(candidateBytes, candidateBytes.length);
            this.logicalToken = Objects.requireNonNull(logicalToken, "logicalToken");
            this.contributingSources = contributingSources;
            this.maxOccurrencesPerSource = maxOccurrencesPerSource;
        }
        public boolean matches(byte[] other) { return Arrays.equals(candidateBytes, other); }
        public int candidateLength() { return candidateBytes.length; }
    }

    public static byte[] canonicalCandidateBytes(ImportModel.Conversation chat, ImportModel.Message message) {
        if (chat == null || message == null) return null;
        if (!message.sourceLocalConversationId.equals(chat.sourceLocalId))
            throw new ProtocolException("source conversation mismatch");
        String account = consistentAccount(chat, message);
        if (account == null || account.isEmpty()) return null;
        if (message.author == null || message.author.isEmpty()) return null;
        if (message.sentMillis == null || message.outgoing == null) return null;
        if (message.kind == null || message.kind == ImportModel.MessageKind.UNKNOWN) return null;
        if (message.attachments == null || !attachmentsEligible(message.attachments)) return null;
        if (message.body == null && message.attachments.isEmpty()) return null;
        if (!conversationEligible(chat, message)) return null;
        boolean verifiedEvent = verifiedEventPresent(message);
        try {
            BoundedBuffer buffer = new BoundedBuffer(1024, MAX_CANDIDATE_BYTES);
            DataOutputStream out = new DataOutputStream(buffer);
            out.writeByte(CANDIDATE_VERSION);
            writeString(out, 1, account);
            writeConversation(out, chat);
            writeString(out, 2, message.author);
            out.writeLong(message.sentMillis.longValue());
            out.writeByte(message.outgoing.booleanValue() ? 2 : 1);
            out.writeByte(message.kind.ordinal());
            writeString(out, 3, message.body);
            out.writeInt(message.attachments.size());
            for (ImportModel.AttachmentIdentity attachment : message.attachments) {
                writeString(out, 4, attachment.contentHash);
                writeNullableLong(out, attachment.sizeBytes);
                writeString(out, 5, attachment.mimeType);
            }
            writeString(out, 6, verifiedEvent ? message.verifiedEventNamespace : null);
            writeString(out, 7, verifiedEvent ? message.verifiedEventId : null);
            out.flush();
            return buffer.toByteArray();
        } catch (IOException failure) { throw new IllegalStateException("packing failed", failure); }
    }

    /** Origins can grow across sources. More than one distinct matching logical
     * token, or more than one occurrence in a source, stays ambiguous. */
    public static MergePlan selectMerge(byte[] incomingCandidate, int incomingOccurrences,
            List<ExistingCandidate> existingCandidates) {
        if (incomingCandidate != null && incomingCandidate.length > MAX_CANDIDATE_BYTES)
            throw new ProtocolException("candidate bound");
        if (incomingCandidate == null || incomingCandidate.length == 0 || incomingOccurrences != 1)
            return new MergePlan(Decision.DISTINCT, null);
        ExistingCandidate match = null;
        int logicalMatches = 0;
        if (existingCandidates != null) {
            for (ExistingCandidate candidate : existingCandidates) {
                if (candidate != null && candidate.matches(incomingCandidate)) {
                    logicalMatches++;
                    if (match == null) match = candidate;
                }
            }
        }
        if (logicalMatches == 0) return new MergePlan(Decision.NEW, null);
        if (logicalMatches > 1) return new MergePlan(Decision.DISTINCT, null);
        if (match.maxOccurrencesPerSource != 1) return new MergePlan(Decision.DISTINCT, null);
        return new MergePlan(Decision.ATTACH, match.logicalToken);
    }

    private static String consistentAccount(ImportModel.Conversation chat, ImportModel.Message message) {
        if (chat.canonicalAccount == null || message.account == null) return null;
        if (!chat.canonicalAccount.equals(message.account)) throw new ProtocolException("account evidence");
        return message.account.isEmpty() ? null : message.account;
    }
    private static void checkEvidence(ImportModel.Conversation chat, ImportModel.Message message) {
        ImportModel.ConversationEvidence evidence = message.conversationEvidence;
        if (evidence == null) return;
        if (chat.canonicalConversationId != null && evidence.canonicalConversationId != null
                && !chat.canonicalConversationId.equals(evidence.canonicalConversationId))
            throw new ProtocolException("conversation id evidence");
        if (chat.group != null && evidence.group != null && !chat.group.equals(evidence.group))
            throw new ProtocolException("conversation group evidence");
        if (chat.canonicalParticipants != null && evidence.canonicalParticipants != null
                && !sorted(chat.canonicalParticipants).equals(sorted(evidence.canonicalParticipants)))
            throw new ProtocolException("participants evidence");
    }
    private static List<String> sorted(List<String> participants) {
        if (participants.size() > MAX_PARTICIPANTS) throw new ProtocolException("participants bound");
        List<String> copy = new ArrayList<String>();
        for (String participant : participants) {
            if (participant == null) throw new ProtocolException("null participant");
            copy.add(participant);
        }
        Collections.sort(copy);
        return copy;
    }
    private static boolean conversationEligible(ImportModel.Conversation chat, ImportModel.Message message) {
        checkEvidence(chat, message);
        if (chat.group == null) return false;
        if (chat.canonicalConversationId != null) return !chat.canonicalConversationId.isEmpty();
        if (chat.canonicalParticipants == null || chat.canonicalParticipants.isEmpty()) return false;
        for (String participant : chat.canonicalParticipants)
            if (participant == null || participant.isEmpty()) return false;
        return true;
    }
    private static boolean attachmentsEligible(List<ImportModel.AttachmentIdentity> attachments) {
        if (attachments.size() > MAX_ATTACHMENTS) throw new ProtocolException("attachments bound");
        for (ImportModel.AttachmentIdentity attachment : attachments)
            if (attachment == null || attachment.contentHash == null || attachment.contentHash.isEmpty()) return false;
        return true;
    }
    private static boolean verifiedEventPresent(ImportModel.Message message) {
        boolean namespacePresent = message.verifiedEventNamespace != null;
        boolean idPresent = message.verifiedEventId != null;
        if (namespacePresent != idPresent) throw new ProtocolException("event pair");
        if (!namespacePresent) return false;
        if (message.verifiedEventNamespace.isEmpty() || message.verifiedEventId.isEmpty())
            throw new ProtocolException("event empty");
        return true;
    }
    private static void writeConversation(DataOutputStream out, ImportModel.Conversation chat) throws IOException {
        out.writeBoolean(chat.group.booleanValue());
        if (chat.canonicalConversationId != null) {
            out.writeByte(1); writeString(out, 10, chat.canonicalConversationId); return;
        }
        out.writeByte(2);
        List<String> participants = sorted(chat.canonicalParticipants);
        out.writeInt(participants.size());
        for (String participant : participants) writeString(out, 11, participant);
    }
    private static void writeString(DataOutputStream out, int tag, String value) throws IOException {
        out.writeByte(tag);
        if (value == null) { out.writeInt(-1); return; }
        if (value.length() > MAX_FIELD_BYTES) throw new ProtocolException("field bound");
        byte[] bytes = encodeStrict(value);
        if (bytes.length > MAX_FIELD_BYTES) throw new ProtocolException("field bound");
        out.writeInt(bytes.length); out.write(bytes);
    }
    private static void writeNullableLong(DataOutputStream out, Long value) throws IOException {
        out.writeBoolean(value != null);
        if (value != null) out.writeLong(value.longValue());
    }
    private static byte[] encodeStrict(String value) {
        CharsetEncoder encoder = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            ByteBuffer buffer = encoder.encode(CharBuffer.wrap(value));
            byte[] bytes = new byte[buffer.remaining()]; buffer.get(bytes); return bytes;
        } catch (CharacterCodingException failure) { throw new ProtocolException("malformed text"); }
    }
    private static final class BoundedBuffer extends ByteArrayOutputStream {
        private final int limit;
        BoundedBuffer(int initial, int limit) { super(initial); this.limit = limit; }
        @Override public synchronized void write(int value) {
            if (count + 1 > limit) throw new ProtocolException("candidate bound");
            super.write(value);
        }
        @Override public synchronized void write(byte[] bytes, int offset, int length) {
            if (length < 0 || count + length > limit) throw new ProtocolException("candidate bound");
            super.write(bytes, offset, length);
        }
    }
}
