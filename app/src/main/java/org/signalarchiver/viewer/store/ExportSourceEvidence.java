package org.signalarchiver.viewer.store;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import okio.ByteString;
import org.signalarchiver.backup.ExportEvidence.ChatRef;
import org.signalarchiver.backup.ExportEvidence.Direction;
import org.signalarchiver.backup.ExportEvidence.ItemRef;
import org.signalarchiver.backup.ExportEvidence.ProfileKey;
import org.signalarchiver.backup.ExportEvidence.RecipientRef;
import org.signalarchiver.backup.ExportEvidence.Role;
import org.signalarchiver.backup.ExportEvidence.Selected;

public final class ExportSourceEvidence {
    private static final int PROFILE_BYTES = 32, ACI_BYTES = 16, HEADER_BYTES = 76, ITEM_BYTES = 17, MAX_ITEMS = 10_000;
    public static final int MAX_BYTES = HEADER_BYTES + ITEM_BYTES * MAX_ITEMS;
    private ExportSourceEvidence() {}

    public static byte[] encode(Selected source, String expectedDigest, int expectedCount) throws IOException {
        validateDigest(expectedDigest);
        validateCount(expectedCount);
        if (source == null) throw bad("Invalid source");
        if (!expectedDigest.equals(source.sourceDigest())) throw bad("Digest mismatch");
        if (source.headerVersion() != 1L) throw bad("Unsupported version");
        ProfileKey profileKey = source.profileKey();
        if (profileKey == null || profileKey.bytes() == null || profileKey.bytes().size() != PROFILE_BYTES) throw bad("Invalid profile key");
        RecipientRef self = source.self(), contact = source.contact();
        ChatRef chat = source.chat();
        if (self == null || contact == null || chat == null) throw bad("Invalid references");
        if (self.role() != Role.SELF || contact.role() != Role.CONTACT) throw bad("Invalid roles");
        if (self.aci() != null || contact.aci() == null || contact.aci().size() != ACI_BYTES) throw bad("Invalid ACI");
        if (self.id() < 0 || contact.id() < 0 || chat.id() < 0) throw bad("Invalid id");
        if (self.id() == contact.id() || chat.recipientId() != contact.id()) throw bad("Invalid references");
        List<ItemRef> items = source.items();
        if (items == null || items.size() != expectedCount) throw bad("Count mismatch");
        for (int i = 0; i < expectedCount; i++) {
            ItemRef item = items.get(i);
            if (item == null || item.sourceOrder() != i || item.chatId() != chat.id() || item.direction() == null) throw bad("Invalid item");
            if (item.dateSent() < 0 || item.dateReceived() < 0) throw bad("Invalid date");
            long author = item.direction() == Direction.OUTGOING ? self.id() : contact.id();
            if (item.authorId() != author) throw bad("Invalid item");
        }
        byte[] out = new byte[HEADER_BYTES + ITEM_BYTES * expectedCount];
        int p = 0;
        for (int i = 0; i < PROFILE_BYTES; i++) out[p++] = profileKey.bytes().getByte(i);
        for (int i = 0; i < ACI_BYTES; i++) out[p++] = contact.aci().getByte(i);
        putLong(out, p, self.id()); p += 8;
        putLong(out, p, contact.id()); p += 8;
        putLong(out, p, chat.id()); p += 8;
        putInt(out, p, expectedCount); p += 4;
        for (int i = 0; i < expectedCount; i++) {
            ItemRef item = items.get(i);
            out[p++] = item.direction() == Direction.OUTGOING ? (byte) 1 : (byte) 0;
            putLong(out, p, item.dateSent()); p += 8;
            putLong(out, p, item.dateReceived()); p += 8;
        }
        return out;
    }

    public static Selected decode(byte[] encoded, String expectedDigest, int expectedCount) throws IOException {
        validateDigest(expectedDigest);
        validateCount(expectedCount);
        if (encoded == null || encoded.length < HEADER_BYTES || encoded.length > MAX_BYTES) throw bad("Invalid length");
        int count = readInt(encoded, 72);
        if (count != expectedCount) throw bad("Count mismatch");
        if (encoded.length != HEADER_BYTES + ITEM_BYTES * count) throw bad("Invalid length");
        for (int i = 0, off = HEADER_BYTES; i < count; i++, off += ITEM_BYTES) {
            int direction = encoded[off] & 0xff;
            if (direction > 1 || readLong(encoded, off + 1) < 0 || readLong(encoded, off + 9) < 0) throw bad("Invalid item");
        }
        long selfId = readLong(encoded, 48), contactId = readLong(encoded, 56), chatId = readLong(encoded, 64);
        if (selfId < 0 || contactId < 0 || chatId < 0 || selfId == contactId) throw bad("Invalid references");
        RecipientRef self = new RecipientRef(Role.SELF, selfId, null);
        RecipientRef contact = new RecipientRef(Role.CONTACT, contactId, ByteString.of(encoded, PROFILE_BYTES, ACI_BYTES));
        ChatRef chat = new ChatRef(chatId, contactId);
        List<ItemRef> items = new ArrayList<>(count);
        for (int i = 0, off = HEADER_BYTES; i < count; i++, off += ITEM_BYTES) {
            Direction direction = encoded[off] == 0 ? Direction.INCOMING : Direction.OUTGOING;
            long author = direction == Direction.OUTGOING ? selfId : contactId;
            items.add(new ItemRef(i, chatId, author, direction, readLong(encoded, off + 1), readLong(encoded, off + 9)));
        }
        return new Selected(expectedDigest, 1L, new ProfileKey(ByteString.of(encoded, 0, PROFILE_BYTES)), null, null, self, contact, chat, items);
    }

    private static void validateDigest(String digest) throws IOException {
        if (digest == null || digest.length() != 64) throw bad("Invalid digest");
        for (int i = 0; i < 64; i++) {
            char c = digest.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) throw bad("Invalid digest");
        }
    }

    private static void validateCount(int count) throws IOException {
        if (count < 1 || count > MAX_ITEMS) throw bad("Invalid count");
    }

    private static IOException bad(String message) { return new IOException(message); }

    private static void putInt(byte[] out, int off, int value) {
        for (int i = 3; i >= 0; i--) { out[off + i] = (byte) value; value >>>= 8; }
    }

    private static int readInt(byte[] in, int off) {
        int value = 0;
        for (int i = 0; i < 4; i++) value = (value << 8) | (in[off + i] & 0xff);
        return value;
    }

    private static void putLong(byte[] out, int off, long value) {
        for (int i = 7; i >= 0; i--) { out[off + i] = (byte) value; value >>>= 8; }
    }

    private static long readLong(byte[] in, int off) {
        long value = 0;
        for (int i = 0; i < 8; i++) value = (value << 8) | (in[off + i] & 0xffL);
        return value;
    }
}
