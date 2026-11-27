package org.signalarchiver.viewer.store;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.signal.archive.proto.ChatItem;
import org.signalarchiver.viewer.store.VaultModernFrames.NativeFrame;

/** Temporary encrypted chat items and a compact in-memory chronological order. */
final class MixedExportSpool implements AutoCloseable {
    private static final String TABLE = "mixed_export_stage_v1";
    private static final int PAGE = 96;
    private static final int MAX_ITEMS = 2_000_000;
    private static final int MAX_ITEM_BYTES = 512 * 1024;
    private static final long MAX_STAGED_BYTES = 512L << 20;

    private final SQLiteDatabase db;
    private final VaultCrypto crypto;
    private final String domain = "mixed-export:" + UUID.randomUUID() + ":";
    private final boolean modernFirst;
    private final long byteBudget;
    private final ArrayList<Order> order = new ArrayList<>();
    private long stagedBytes;

    record Entry(int id, boolean modern, NativeFrame frame, ChatItem item) {}
    private record Order(int id, long received, long sent, int sourceRank) {}

    @FunctionalInterface
    interface Visitor {
        void accept(Entry row) throws IOException, GeneralSecurityException;
    }

    MixedExportSpool(SQLiteDatabase db, VaultCrypto crypto, boolean modernFirst) {
        this(db, crypto, modernFirst, MAX_STAGED_BYTES);
    }

    MixedExportSpool(SQLiteDatabase db, VaultCrypto crypto, boolean modernFirst, long byteBudget) {
        if (byteBudget <= 0 || byteBudget > MAX_STAGED_BYTES) throw new IllegalArgumentException("Invalid staging budget");
        this.db = db;
        this.byteBudget = byteBudget;
        this.crypto = crypto;
        this.modernFirst = modernFirst;
        if (db.inTransaction()) throw new IllegalStateException("Mixed export already has a transaction");
        db.beginTransactionNonExclusive();
        try {
            db.execSQL("CREATE TEMP TABLE " + TABLE
                    + "(id INTEGER PRIMARY KEY, lookup TEXT, joined INTEGER NOT NULL DEFAULT 0, sealed BLOB NOT NULL)");
            db.execSQL("CREATE INDEX temp.mixed_export_lookup_v1 ON " + TABLE + "(lookup) WHERE lookup IS NOT NULL");
        } catch (RuntimeException failure) {
            db.endTransaction();
            throw failure;
        }
    }

    void append(boolean modern, NativeFrame ref, ChatItem item, String key) throws IOException, GeneralSecurityException {
        if (order.size() == MAX_ITEMS) throw new IOException("Mixed export exceeds the combined supported message count");
        int id = order.size() + 1;
        String lookup = modern ? lookup(key) : null;
        db.execSQL("INSERT INTO temp." + TABLE + " (id,lookup,sealed) VALUES(?,?,?)",
                new Object[]{id, lookup, seal(id, modern, ref, item)});
        order.add(order(id, modern, item));
    }

    Entry match(String key) throws IOException, GeneralSecurityException {
        try (Cursor rows = db.rawQuery("SELECT id,joined,sealed FROM temp." + TABLE
                + " WHERE lookup=? ORDER BY id LIMIT 2", new String[]{lookup(key)})) {
            if (!rows.moveToFirst()) return null;
            boolean joined = rows.getInt(1) != 0;
            int id = rows.getInt(0);
            byte[] sealed = rows.getBlob(2);
            if (joined || rows.moveToNext()) throw new ArchiveExportException(
                    ArchiveExportException.Reason.UNSUPPORTED_HISTORY, "Ambiguous event multiplicity");
            return open(id, sealed);
        }
    }

    void replace(Entry prior, ChatItem item) throws IOException, GeneralSecurityException {
        db.execSQL("UPDATE temp." + TABLE + " SET joined=1,sealed=? WHERE id=?",
                new Object[]{seal(prior.id(), prior.modern(), prior.frame(), item), prior.id()});
        order.set(prior.id()-1, order(prior.id(), prior.modern(), item));
    }

    void writeInOrder(BooleanSupplier cancelled, Visitor visitor) throws IOException, GeneralSecurityException {
        OfflineSnapshot.check(cancelled);
        order.sort(Comparator.comparingLong(Order::received).thenComparingLong(Order::sent)
                .thenComparingInt(Order::sourceRank).thenComparingInt(Order::id));
        for (int start = 0; start < order.size(); start += PAGE) {
            OfflineSnapshot.check(cancelled);
            int count = Math.min(PAGE, order.size()-start);
            String[] ids = new String[count];
            StringBuilder query = new StringBuilder("SELECT s.id,s.sealed FROM temp.")
                    .append(TABLE).append(" AS s JOIN (VALUES ");
            for (int i = 0; i < count; i++) {
                if (i > 0) query.append(',');
                query.append('(').append(i).append(",?)");
                ids[i] = Integer.toString(order.get(start+i).id());
            }
            query.append(") AS selected ON s.id=selected.column2 ORDER BY selected.column1");
            try (Cursor rows = db.rawQuery(query.toString(), ids)) {
                for (int i = 0; i < count; i++) {
                    OfflineSnapshot.check(cancelled);
                    int id = order.get(start+i).id();
                    if (!rows.moveToNext() || rows.getInt(0) != id) throw new IOException("Mixed export order changed");
                    visitor.accept(open(id, rows.getBlob(1)));
                }
                if (rows.moveToNext()) throw new IOException("Unexpected mixed export row");
            }
        }
    }

    private String lookup(String key) throws GeneralSecurityException {
        return crypto.token((domain + "lookup:" + key).getBytes(StandardCharsets.UTF_8));
    }

    private Order order(int id, boolean modern, ChatItem item) {
        long received = item.incoming != null && item.incoming.dateReceived != 0
                ? item.incoming.dateReceived : item.dateSent;
        return new Order(id, received, item.dateSent, modern == modernFirst ? 0 : 1);
    }

    private byte[] seal(int id, boolean modern, NativeFrame ref, ChatItem item)
            throws IOException, GeneralSecurityException {
        if (ChatItem.ADAPTER.encodedSize(item) > MAX_ITEM_BYTES || (ref.record() != null && ref.record().length() > 64)) {
            throw new IOException("Mixed export event exceeds the frame budget");
        }
        var buffer = new ByteArrayOutputStream();
        try (var out = new DataOutputStream(buffer)) {
            out.writeBoolean(modern);
            out.writeLong(ref.ordinal());
            out.writeBoolean(ref.record() != null);
            if (ref.record() != null) out.writeUTF(ref.record());
            out.writeInt(ref.attachmentCount());
            out.write(item.encode());
        }
        byte[] clear = buffer.toByteArray();
        try {
            byte[] sealed = crypto.encrypt(domain + id, clear);
            // Include replaced payloads in the write budget. A replacement may leave old pages in the temp file.
            if (sealed.length > byteBudget - stagedBytes) {
                throw new IOException("Mixed export exceeds the encrypted staging byte budget");
            }
            stagedBytes += sealed.length;
            return sealed;
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    private Entry open(int id, byte[] sealed) throws IOException, GeneralSecurityException {
        byte[] clear = crypto.decrypt(domain + id, sealed);
        try (var in = new DataInputStream(new ByteArrayInputStream(clear))) {
            boolean modern = in.readBoolean();
            long ordinal = in.readLong();
            String record = in.readBoolean() ? in.readUTF() : null;
            int count = in.readInt();
            ChatItem item = ChatItem.ADAPTER.decode(in);
            return new Entry(id, modern, new NativeFrame(ordinal, record, count, null), item);
        } finally { Arrays.fill(clear, (byte) 0); }
    }

    @Override public void close() {
        // This transaction has no persistent writes. Rolling back removes the temp table and index.
        db.endTransaction();
    }
}