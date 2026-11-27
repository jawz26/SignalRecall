package org.signalarchiver.viewer.store;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import com.example.signalarchivereader.backup.LegacyLayoutReader.Call;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/** Source-scoped call records published in the same transaction as the source. */
final class VaultCalls {
    private static final String TABLE = "archive_calls_v1";
    private static final String DDL = "CREATE TABLE " + TABLE
            + " (source TEXT NOT NULL REFERENCES source_evidence_v4(source_token) ON DELETE CASCADE,"
            + " ordinal INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(source,ordinal)) WITHOUT ROWID";
    private final SQLiteDatabase db;
    private final VaultCrypto crypto;

    VaultCalls(SQLiteDatabase db, VaultCrypto crypto) throws IOException {
        this.db = db;
        this.crypto = crypto;
        present();
    }

    private boolean present() throws IOException {
        try (Cursor rows = db.rawQuery("SELECT type,sql FROM sqlite_master WHERE name=?",
                new String[]{TABLE})) {
            if (!rows.moveToFirst()) return false;
            if (!"table".equals(rows.getString(0)) || !DDL.equals(rows.getString(1)) || rows.moveToNext()) {
                throw new IOException("Call archive schema is invalid");
            }
        }
        try (Cursor rows = db.rawQuery("SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name=?",
                new String[]{TABLE})) {
            if (rows.moveToFirst()) throw new IOException("Unexpected call archive trigger");
        }
        return true;
    }

    void publish(String source, List<Call> calls) throws IOException, GeneralSecurityException {
        if (calls.isEmpty()) return;
        if (!db.inTransaction()) throw new IllegalStateException("Call publication requires a transaction");
        if (!present()) db.execSQL(DDL);
        try (var insert = db.compileStatement("INSERT INTO " + TABLE + "(source,ordinal,payload) VALUES(?,?,?)")) {
            insert.bindString(1, source);
            for (int index = 0; index < calls.size(); index++) {
                var call = calls.get(index);
                var bytes = new ByteArrayOutputStream();
                try (var out = new DataOutputStream(bytes)) {
                    out.writeLong(call.time());
                    out.writeUTF(call.key());
                    field(out, call.peer());
                    field(out, call.type());
                    field(out, call.direction());
                    field(out, call.state());
                }
                byte[] clear = bytes.toByteArray();
                try {
                    insert.bindLong(2, index);
                    insert.bindBlob(3, crypto.encrypt(domain(source, index), clear));
                    insert.executeInsert();
                } finally { Arrays.fill(clear, (byte) 0); }
            }
        }
    }

    List<Call> read() throws IOException, GeneralSecurityException {
        if (!present()) return List.of();
        List<Call> calls = new ArrayList<>();
        try (Cursor rows = db.rawQuery("SELECT source,ordinal,payload FROM " + TABLE, null)) {
            while (rows.moveToNext()) {
                byte[] clear = crypto.decrypt(domain(rows.getString(0), rows.getLong(1)), rows.getBlob(2));
                try (var in = new DataInputStream(new ByteArrayInputStream(clear))) {
                    long time = in.readLong();
                    var call = new Call(in.readUTF(), time, field(in), field(in), field(in), field(in));
                    if (in.read() != -1) throw new IOException("Invalid archived call");
                    calls.add(call);
                } finally { Arrays.fill(clear, (byte) 0); }
            }
        }
        calls.sort(Comparator.comparingLong(Call::time).reversed());
        return List.copyOf(calls);
    }

    private static String domain(String source, long ordinal) { return "archive-call:v1:" + source + ":" + ordinal; }

    private static void field(DataOutputStream out, String value) throws IOException {
        out.writeBoolean(value != null);
        if (value != null) out.writeUTF(value);
    }

    private static String field(DataInputStream in) throws IOException {
        return in.readBoolean() ? in.readUTF() : null;
    }
}
