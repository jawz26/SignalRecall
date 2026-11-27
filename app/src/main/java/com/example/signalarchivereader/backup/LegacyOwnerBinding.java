package com.example.signalarchivereader.backup;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/** Owner evidence for the strict legacy profile. Raw recovery material stays within the reader. */
public final class LegacyOwnerBinding {
    private static final long SECURE_PUSH = 0x800000L | 0x200000L;
    private static final long SENT = SECURE_PUSH | 23;
    private static final long INBOX = SECURE_PUSH | 20;
    private static final byte[] BACKUP_KEY = "20240801_SIGNAL_BACKUP_KEY".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BACKUP_ID = "20241024_SIGNAL_BACKUP_ID:".getBytes(StandardCharsets.US_ASCII);
    private final String selfAci;
    private final byte[] id;
    private final long selfRecipientId;
    private byte[] profileKey;

    private LegacyOwnerBinding(String selfAci, long selfRecipientId, byte[] id) {
        this.selfAci = selfAci;
        this.selfRecipientId = selfRecipientId;
        this.id = id;
    }
    public String selfAci() { return selfAci; }
    public byte[] backupId() { return id.clone(); }
    long selfRecipientId() { return selfRecipientId; }

    void retainProfileKey(String encoded) {
        if (encoded == null || encoded.length() != 44) return;
        try {
            byte[] decoded = java.util.Base64.getDecoder().decode(encoded);
            if (decoded.length == 32) profileKey = decoded;
            else Arrays.fill(decoded, (byte) 0);
        } catch (IllegalArgumentException ignored) {
            // Invalid optional profile metadata does not prevent browsing the source.
        }
    }

    public byte[] takeProfileKey() {
        byte[] retained = profileKey;
        profileKey = null;
        return retained;
    }

    static LegacyOwnerBinding from(LegacyAuthenticatedProjection.Snapshot source, byte[] pool)
            throws IOException {
        Map<Long, Long> peers = new HashMap<>();
        for (var thread : source.threads()) peers.put(thread.id(), thread.recipientId());
        String self = null;
        Long selfId = null;
        boolean sawSent = false;
        boolean sawInbox = false;
        for (var message : source.messages()) {
            boolean sent = message.type() == SENT;
            if (!sent && message.type() != INBOX) return null;
            String owner = sent ? message.senderAci() : message.recipientAci();
            String other = sent ? message.recipientAci() : message.senderAci();
            Long ownerId = sent ? message.senderRecipientId() : message.destinationRecipientId();
            Long otherId = sent ? message.destinationRecipientId() : message.senderRecipientId();
            if (owner == null || other == null || owner.equals(other) || ownerId == null || otherId == null
                    || ownerId.equals(otherId) || !otherId.equals(peers.get(message.threadId()))) return null;
            if (self != null && (!self.equals(owner) || !selfId.equals(ownerId))) return null;
            self = owner;
            selfId = ownerId;
            sawSent |= sent;
            sawInbox |= !sent;
        }
        if (!sawSent || !sawInbox) return null;
        try {
            return new LegacyOwnerBinding(self, selfId, deriveBackupId(UUID.fromString(self), pool));
        } catch (GeneralSecurityException | IllegalArgumentException problem) {
            throw new IOException("Could not validate backup ownership", problem);
        }
    }

    static byte[] deriveBackupId(UUID aci, byte[] pool) throws GeneralSecurityException {
        byte[] backupKey = derive(pool, BACKUP_KEY, 32);
        try {
            byte[] info = ByteBuffer.allocate(BACKUP_ID.length + 16).put(BACKUP_ID)
                    .putLong(aci.getMostSignificantBits()).putLong(aci.getLeastSignificantBits()).array();
            return derive(backupKey, info, 16);
        } finally {
            Arrays.fill(backupKey, (byte) 0);
        }
    }

    private static byte[] derive(byte[] material, byte[] info, int length) throws GeneralSecurityException {
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = hmac.doFinal(material);
        try {
            hmac.init(new SecretKeySpec(prk, "HmacSHA256"));
            hmac.update(info);
            byte[] full = hmac.doFinal(new byte[]{1});
            try { return Arrays.copyOf(full, length); }
            finally { Arrays.fill(full, (byte) 0); }
        } finally { Arrays.fill(prk, (byte) 0); }
    }
}
