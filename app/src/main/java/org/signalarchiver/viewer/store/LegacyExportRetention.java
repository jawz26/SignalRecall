package org.signalarchiver.viewer.store;

import android.database.sqlite.SQLiteDatabase;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import org.signal.archive.proto.BackupInfo;
import org.signal.archive.proto.ChatItem;
import org.signal.archive.proto.Frame;
import org.signal.archive.proto.Recipient;

/** A transaction-local multiset of the message events from the prior export. */
final class LegacyExportRetention implements AutoCloseable {
    private static final String TABLE = "legacy_refresh_items";
    private final SQLiteDatabase db;
    private final VaultCrypto crypto;

    LegacyExportRetention(SQLiteDatabase db, VaultCrypto crypto) {
        if (!db.inTransaction()) throw new IllegalStateException("Refresh requires a transaction");
        this.db = db;
        this.crypto = crypto;
        db.execSQL("CREATE TEMP TABLE " + TABLE + " (token TEXT PRIMARY KEY, remaining INTEGER NOT NULL)");
    }

    void remember(VaultModernFrames frames, VaultModernFrames.Proof proof, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        try (var increment = db.compileStatement("UPDATE " + TABLE + " SET remaining=remaining+1 WHERE token=?");
             var insert = db.compileStatement("INSERT INTO " + TABLE + " VALUES(?,1)")) {
            visit(frames, proof, cancelled, token -> {
                increment.bindString(1, token);
                if (increment.executeUpdateDelete() == 0) {
                    insert.bindString(1, token);
                    insert.executeInsert();
                }
            });
        }
    }

    boolean preserves(VaultModernFrames frames, VaultModernFrames.Proof proof, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        try (var consume = db.compileStatement("UPDATE " + TABLE + " SET remaining=remaining-1"
                + " WHERE token=? AND remaining>0")) {
            visit(frames, proof, cancelled, token -> {
                consume.bindString(1, token);
                consume.executeUpdateDelete();
            });
        }
        try (var missing = db.rawQuery("SELECT 1 FROM " + TABLE + " WHERE remaining>0 LIMIT 1", null)) {
            return !missing.moveToFirst();
        }
    }

    @FunctionalInterface
    private interface TokenConsumer {
        void accept(String token);
    }

    private void visit(VaultModernFrames frames, VaultModernFrames.Proof proof, BooleanSupplier cancelled,
                       TokenConsumer consume) throws IOException, GeneralSecurityException {
        var recipients = new HashMap<Long, String>();
        var chats = new HashMap<Long, String>();
        frames.scan(proof, cancelled, nativeFrame -> {
            if (nativeFrame.ordinal() == 0) {
                final BackupInfo header;
                try {
                    header = BackupInfo.ADAPTER.decode(nativeFrame.data());
                } catch (IOException e) {
                    throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_LEGACY_RECORDS,
                            "The saved export header is malformed.");
                }
                if (header.version != 1 || header.backupTimeMs <= 0) {
                    throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_LEGACY_RECORDS,
                            "The saved export header is not a supported legacy header.");
                }
                byte[] canonicalHeader = new BackupInfo.Builder()
                        .version(1)
                        .backupTimeMs(header.backupTimeMs)
                        .build()
                        .encode();
                if (!Arrays.equals(nativeFrame.data(), canonicalHeader)) {
                    throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_LEGACY_RECORDS,
                            "The saved export header is not the canonical legacy header.");
                }
                return;
            }
            var frame = Frame.ADAPTER.decode(nativeFrame.data());
            if (frame.recipient != null) {
                var recipient = frame.recipient;
                String identity = recipientKey(recipient);
                recipients.put(recipient.id, identity);
                consume.accept(token("recipient\n" + identity, recipient.newBuilder().id(0).build().encode()));
            } else if (frame.chat != null) {
                var chat = frame.chat;
                String identity = require(recipients, chat.recipientId);
                chats.put(chat.id, identity);
                consume.accept(token("chat\n" + identity, chat.newBuilder().id(0).recipientId(0).build().encode()));
            } else if (frame.chatItem != null) {
                String link = nativeFrame.record() + "\n" + nativeFrame.attachmentCount();
                if (nativeFrame.attachmentRoles() != null) link += "\n" + Arrays.toString(nativeFrame.attachmentRoles());
                retainItem(frame.chatItem, "item\n" + link, chats, recipients, consume);
            } else if (frame.account == null) {
                throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_LEGACY_RECORDS,
                        "The saved export contains a record this version cannot safely rebuild.");
            }
        });
    }

    private void retainItem(ChatItem item, String scope, Map<Long, String> chats, Map<Long, String> recipients,
                            TokenConsumer consume) throws IOException, GeneralSecurityException {
        String chat = require(chats, item.chatId);
        String author = require(recipients, item.authorId);
        var base = item.newBuilder().chatId(0).authorId(0).revisions(List.of());
        if (item.outgoing != null) base.outgoing(item.outgoing.newBuilder().sendStatus(List.of()).build());
        var message = item.standardMessage;
        if (message != null) base.standardMessage(message.newBuilder().quote(null).reactions(List.of()).build());
        String core = token(scope + "\n" + chat + "\n" + author, base.build().encode());
        consume.accept(core);
        // Supplemental records can grow as more source messages become exportable.
        if (message != null) {
            if (message.quote != null) {
                var quote = message.quote;
                String quotedAuthor = require(recipients, quote.authorId);
                consume.accept(token("quote\n" + core + "\n" + quotedAuthor,
                        quote.newBuilder().authorId(0).build().encode()));
            }
            for (var reaction : message.reactions) {
                String reactor = require(recipients, reaction.authorId);
                consume.accept(token("reaction\n" + core + "\n" + reactor,
                        reaction.newBuilder().authorId(0).build().encode()));
            }
        }
        if (item.outgoing != null) {
            for (var status : item.outgoing.sendStatus) {
                String receiver = require(recipients, status.recipientId);
                consume.accept(token("receipt\n" + core + "\n" + receiver,
                        status.newBuilder().recipientId(0).build().encode()));
            }
        }
        for (var revision : item.revisions) {
            if (!revision.revisions.isEmpty()) throw new IOException("Nested legacy export revision");
            retainItem(revision, "revision\n" + core, chats, recipients, consume);
        }
    }

    private String token(String context, byte[] payload) throws GeneralSecurityException {
        byte[] prefix = ("legacy-refresh:v1\n" + context).getBytes(StandardCharsets.UTF_8);
        return crypto.token(ByteBuffer.allocate(prefix.length + 1 + payload.length)
                .put(prefix).put((byte) 0).put(payload).array());
    }

    private static String recipientKey(Recipient recipient) throws IOException {
        if (recipient.self != null) return "self";
        if (recipient.group != null) return "group:" + recipient.group.masterKey.hex();
        if (recipient.contact != null) {
            if (recipient.contact.aci != null) return "aci:" + recipient.contact.aci.hex();
            if (recipient.contact.e164 != null) return "phone:" + recipient.contact.e164;
        }
        throw new IOException("Unsupported retained legacy recipient");
    }

    private static String require(Map<Long, String> entries, long id) throws IOException {
        String value = entries.get(id);
        if (value == null) throw new IOException("Missing legacy export recipient or chat");
        return value;
    }

    @Override public void close() {
        db.execSQL("DROP TABLE temp." + TABLE);
    }
}