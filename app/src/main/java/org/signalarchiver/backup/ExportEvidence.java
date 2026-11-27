package org.signalarchiver.backup;

import okio.ByteString;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.signal.archive.proto.*;

/**
 * Trusted-source projection of an already authenticated backup: evidence, never authentication.
 * Records only the 32-byte profile key, allowlisted names when present, typed recipient roles/IDs,
 * the 1:1 chat ID, per-item source order, author/peer roles and timestamp evidence; never SVR PIN,
 * recovery secrets, raw frames, whole AccountData or blobs/media. Uncovered: decryption, media,
 * groups, reactions/edits/deletes, quotes and other frame kinds. older v4 without persisted evidence refuses export. toString never renders key or ACI bytes.
 */
public final class ExportEvidence {
  public static final int PROFILE_KEY_BYTES=32, CONTACT_ACI_BYTES=16, MAX_NAME_LENGTH=256, MAX_ITEMS=10_000;
  public interface Result {}
  public enum Refusal { DIGEST_MALFORMED, HEADER_INVALID, FRAMES_INVALID, FRAME_UNSUPPORTED,
    ACCOUNT_COUNT, PROFILE_KEY_ABSENT, PROFILE_KEY_LENGTH, RECIPIENT_COUNT, RECIPIENT_ROLE,
    RECIPIENT_DUPLICATE, SELF_CONTACT_COLLISION, CHAT_COUNT, CHAT_RELATIONSHIP, ITEM_CHAT,
    ITEM_AUTHOR, ITEM_ROLE, FRAME_ORDER, NAME_LENGTH, COUNT_LIMIT, ITEM_KIND,
    CONTACT_ACI_LENGTH, MISSING_V4_ACCOUNT_AND_RECIPIENT_EVIDENCE }
  public enum Role { SELF, CONTACT }
  public enum Direction { INCOMING, OUTGOING }
  public record ProfileKey(ByteString bytes) {
    public ProfileKey { if (bytes == null || bytes.size() != PROFILE_KEY_BYTES) throw new IllegalArgumentException(); }
    @Override public String toString() { return "ProfileKey[redacted]"; }
  }
  public record RecipientRef(Role role, long id, ByteString aci) {
    @Override public String toString() { return "RecipientRef[" + role + ",id=" + id + (aci == null || aci.size() == 0 ? "" : ",aci=<redacted>") + "]"; }
  }
  public record ChatRef(long id, long recipientId) {}
  public record ItemRef(int sourceOrder, long chatId, long authorId, Direction direction, long dateSent, long dateReceived) {}
  public record Selected(String sourceDigest, long headerVersion, ProfileKey profileKey, String givenName,
      String familyName, RecipientRef self, RecipientRef contact, ChatRef chat, List<ItemRef> items) implements Result {
    public Selected { items=List.copyOf(items); }
    @Override public String toString(){return "Selected[names=<redacted>,self="+self+",contact="+contact+",chat="+chat+",items="+items.size()+"]";}
  }
  public record Refused(Refusal reason) implements Result {}
  private record RecipientPair(RecipientRef self, RecipientRef contact) implements Result {}

  public static Result project(String sourceDigest, BackupInfo header, List<Frame> frames) {
    if (sourceDigest == null || !sourceDigest.matches("[0-9a-fA-F]{64}")) return new Refused(Refusal.DIGEST_MALFORMED);
    if (header==null||header.version!=1L) return new Refused(Refusal.HEADER_INVALID);
    if (frames == null) return new Refused(Refusal.FRAMES_INVALID);
    AccountData account=null; Chat chat=null;
    var recipients=new ArrayList<Recipient>(); var items=new ArrayList<ChatItem>();
    for (int i=0;i<frames.size();i++) {
     Frame f=frames.get(i);
     if (f==null) return new Refused(Refusal.FRAMES_INVALID);
     int n=(f.account!=null?1:0)+(f.recipient!=null?1:0)+(f.chat!=null?1:0)+(f.chatItem!=null?1:0);
     if (n!=1) return new Refused(n==0?Refusal.FRAME_UNSUPPORTED:Refusal.FRAMES_INVALID);
     if (f.account!=null) {
      if (i!=0||account!=null) return new Refused(Refusal.FRAME_ORDER);
      account=f.account;
     } else if (f.recipient!=null) {
      if (account==null||chat!=null||recipients.size()>=2) return new Refused(Refusal.FRAME_ORDER);
      recipients.add(f.recipient);
     } else if (f.chat!=null) {
      if (account==null||recipients.size()!=2||chat!=null) return new Refused(Refusal.FRAME_ORDER);
      chat=f.chat;
     } else {
      if (chat==null) return new Refused(Refusal.FRAME_ORDER);
      if (items.size()>=MAX_ITEMS) return new Refused(Refusal.COUNT_LIMIT);
      items.add(f.chatItem);
     }
    }
    if (account==null) return new Refused(Refusal.ACCOUNT_COUNT);
    if (chat==null) return new Refused(Refusal.CHAT_COUNT);
    ByteString key=account.profileKey;
    if (key==null||key.size()==0) return new Refused(Refusal.PROFILE_KEY_ABSENT);
    if (key.size()!=PROFILE_KEY_BYTES) return new Refused(Refusal.PROFILE_KEY_LENGTH);
    if (tooLong(account.givenName)||tooLong(account.familyName)) return new Refused(Refusal.NAME_LENGTH);
    Result split=splitRecipients(recipients);
    if (!(split instanceof RecipientPair pair)) return split;
    if (chat.recipientId!=pair.contact().id()) return new Refused(Refusal.CHAT_RELATIONSHIP);
    List<ItemRef> projected = new ArrayList<>(items.size());
    for (ChatItem item:items) {
     if (item.standardMessage==null) return new Refused(Refusal.ITEM_KIND);
     boolean in=item.incoming!=null, out=item.outgoing!=null;
     if (in==out) return new Refused(Refusal.ITEM_ROLE);
     if (item.chatId!=chat.id) return new Refused(Refusal.ITEM_CHAT);
     long expected=in?pair.contact().id():pair.self().id();
     if (item.authorId!=expected) return new Refused(Refusal.ITEM_AUTHOR);
     long received=in?item.incoming.dateReceived:item.outgoing.dateReceived;
     projected.add(new ItemRef(projected.size(),chat.id,item.authorId,in?Direction.INCOMING:Direction.OUTGOING,item.dateSent,received));
    }
    return new Selected(sourceDigest, header.version, new ProfileKey(key),
        emptyOrNull(account.givenName), emptyOrNull(account.familyName), pair.self(), pair.contact(),
        new ChatRef(chat.id, chat.recipientId), projected);
  }


  private static Result splitRecipients(List<Recipient> recipients) {
    if (recipients.size() != 2) return new Refused(Refusal.RECIPIENT_COUNT);
    RecipientRef self = null, contact = null;
    Set<Long> ids = new HashSet<>();
    for (Recipient r : recipients) {
      boolean isSelf = r.self != null, isContact = r.contact != null;
      if (isSelf == isContact) return new Refused(Refusal.RECIPIENT_ROLE);
      if (!ids.add(r.id)) return new Refused(Refusal.RECIPIENT_DUPLICATE);
      if (isSelf) { if (self != null) return new Refused(Refusal.RECIPIENT_ROLE); self = new RecipientRef(Role.SELF, r.id, null); }
      else {
        if (contact != null) return new Refused(Refusal.RECIPIENT_ROLE);
        ByteString aci=r.contact.aci;
        if (aci==null||aci.size()!=CONTACT_ACI_BYTES) return new Refused(Refusal.CONTACT_ACI_LENGTH);
        contact=new RecipientRef(Role.CONTACT,r.id,aci);
      }
    }
    if (self == null || contact == null) return new Refused(Refusal.RECIPIENT_ROLE);
    if (self.id() == contact.id()) return new Refused(Refusal.SELF_CONTACT_COLLISION);
    return new RecipientPair(self, contact);
  }

  private static boolean tooLong(String s){return s!=null&&s.length()>MAX_NAME_LENGTH;}

  private static String emptyOrNull(String value) {
    return value == null || value.isEmpty() ? null : value;
  }
}
