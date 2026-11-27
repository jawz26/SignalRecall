package org.signalarchiver.viewer.store;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

final class VaultV4Schema {
    private static final String[] TABLES = {
        "source_evidence_v4", "catalog_evidence_v4", "record_evidence_v4",
        "media_object_v4", "media_chunk_v4"
    };

    private static final String[] DDL = {
        "CREATE TABLE source_evidence_v4 (" +
            "source_token TEXT NOT NULL PRIMARY KEY CHECK(typeof(source_token)='text' " +
            "AND length(source_token)=64 AND length(CAST(source_token AS BLOB))=64 " +
            "AND instr(CAST(source_token AS BLOB),X'00')=0 " +
            "AND source_token NOT GLOB '*[^0-9a-f]*')," +
            "candidate_identity_token TEXT UNIQUE CHECK(candidate_identity_token IS NULL OR " +
            "(typeof(candidate_identity_token)='text' AND length(candidate_identity_token)=64 " +
            "AND length(CAST(candidate_identity_token AS BLOB))=64 " +
            "AND instr(CAST(candidate_identity_token AS BLOB),X'00')=0 " +
            "AND candidate_identity_token NOT GLOB '*[^0-9a-f]*'))," +
            "record_count INTEGER NOT NULL CHECK(typeof(record_count)='integer' AND record_count>=0)," +
            "sealed_payload BLOB NOT NULL CHECK(typeof(sealed_payload)='blob' AND length(sealed_payload)>0)" +
            ") WITHOUT ROWID",
        "CREATE TABLE catalog_evidence_v4 (" +
            "source_token TEXT NOT NULL CHECK(typeof(source_token)='text' AND length(source_token)=64 " +
            "AND length(CAST(source_token AS BLOB))=64 AND instr(CAST(source_token AS BLOB),X'00')=0 " +
            "AND source_token NOT GLOB '*[^0-9a-f]*')," +
            "catalog_token TEXT NOT NULL CHECK(typeof(catalog_token)='text' AND length(catalog_token)=64 " +
            "AND length(CAST(catalog_token AS BLOB))=64 AND instr(CAST(catalog_token AS BLOB),X'00')=0 " +
            "AND catalog_token NOT GLOB '*[^0-9a-f]*')," +
            "sealed_payload BLOB NOT NULL CHECK(typeof(sealed_payload)='blob' AND length(sealed_payload)>0)," +
            "PRIMARY KEY(source_token,catalog_token)," +
            "FOREIGN KEY(source_token) REFERENCES source_evidence_v4(source_token) ON DELETE CASCADE" +
            ") WITHOUT ROWID",
        "CREATE TABLE record_evidence_v4 (" +
            "source_token TEXT NOT NULL CHECK(typeof(source_token)='text' AND length(source_token)=64 " +
            "AND length(CAST(source_token AS BLOB))=64 AND instr(CAST(source_token AS BLOB),X'00')=0 " +
            "AND source_token NOT GLOB '*[^0-9a-f]*')," +
            "record_token TEXT NOT NULL CHECK(typeof(record_token)='text' AND length(record_token)=64 " +
            "AND length(CAST(record_token AS BLOB))=64 AND instr(CAST(record_token AS BLOB),X'00')=0 " +
            "AND record_token NOT GLOB '*[^0-9a-f]*')," +
            "catalog_token TEXT NOT NULL CHECK(typeof(catalog_token)='text' AND length(catalog_token)=64 " +
            "AND length(CAST(catalog_token AS BLOB))=64 AND instr(CAST(catalog_token AS BLOB),X'00')=0 " +
            "AND catalog_token NOT GLOB '*[^0-9a-f]*')," +
            "sealed_payload BLOB NOT NULL CHECK(typeof(sealed_payload)='blob' AND length(sealed_payload)>0)," +
            "PRIMARY KEY(source_token,record_token)," +
            "UNIQUE(source_token,catalog_token)," +
            "FOREIGN KEY(source_token) REFERENCES source_evidence_v4(source_token) ON DELETE CASCADE," +
            "FOREIGN KEY(source_token,catalog_token) " +
            "REFERENCES catalog_evidence_v4(source_token,catalog_token) ON DELETE CASCADE" +
            ") WITHOUT ROWID",
        "CREATE TABLE media_object_v4 (" +
            "source_token TEXT NOT NULL CHECK(typeof(source_token)='text' AND length(source_token)=64 " +
            "AND length(CAST(source_token AS BLOB))=64 AND instr(CAST(source_token AS BLOB),X'00')=0 " +
            "AND source_token NOT GLOB '*[^0-9a-f]*')," +
            "media_token TEXT NOT NULL CHECK(typeof(media_token)='text' AND length(media_token)=64 " +
            "AND length(CAST(media_token AS BLOB))=64 AND instr(CAST(media_token AS BLOB),X'00')=0 " +
            "AND media_token NOT GLOB '*[^0-9a-f]*')," +
            "sealed_manifest BLOB NOT NULL CHECK(typeof(sealed_manifest)='blob' AND length(sealed_manifest)>0)," +
            "PRIMARY KEY(source_token,media_token)," +
            "FOREIGN KEY(source_token) REFERENCES source_evidence_v4(source_token) ON DELETE CASCADE" +
            ") WITHOUT ROWID",
        "CREATE TABLE media_chunk_v4 (" +
            "source_token TEXT NOT NULL CHECK(typeof(source_token)='text' AND length(source_token)=64 " +
            "AND length(CAST(source_token AS BLOB))=64 AND instr(CAST(source_token AS BLOB),X'00')=0 " +
            "AND source_token NOT GLOB '*[^0-9a-f]*')," +
            "media_token TEXT NOT NULL CHECK(typeof(media_token)='text' AND length(media_token)=64 " +
            "AND length(CAST(media_token AS BLOB))=64 AND instr(CAST(media_token AS BLOB),X'00')=0 " +
            "AND media_token NOT GLOB '*[^0-9a-f]*')," +
            "chunk_no INTEGER NOT NULL CHECK(typeof(chunk_no)='integer' AND chunk_no>=0)," +
            "sealed_chunk BLOB NOT NULL CHECK(typeof(sealed_chunk)='blob' AND length(sealed_chunk)>0)," +
            "PRIMARY KEY(source_token,media_token,chunk_no)," +
            "FOREIGN KEY(source_token,media_token) " +
            "REFERENCES media_object_v4(source_token,media_token) ON DELETE CASCADE" +
            ") WITHOUT ROWID"
    };

    private VaultV4Schema() {}

    static void migrate(SQLiteDatabase db, Runnable hook) throws IOException {
        int version = db.getVersion();
        if (version == 4) {
            verifyAtV4(db);
            return;
        }
        if (version != 3) throw new IOException("Unsupported schema version");
        if (db.inTransaction()) throw new IOException("Migration requires no active transaction");

        VaultV3Schema.migrate(db, null);
        requireForeignKeys(db);
        rejectPreexistingV4(db);

        boolean started = false;
        try {
            db.beginTransaction();
            started = true;
            if (db.getVersion() != 3) throw new IOException("Schema version changed");
            rejectPreexistingV4(db);
            for (String sql : DDL) db.execSQL(sql);
            verifyV4Objects(db);
            if (hook != null) hook.run();
            db.setVersion(4);
            db.setTransactionSuccessful();
        } catch (IOException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new IOException("V4 migration failed");
        } finally {
            if (started) {
                try {
                    db.endTransaction();
                } catch (RuntimeException e) {
                    throw new IOException("V4 transaction failed");
                }
            }
        }
    }

    static void verifyAtV4(SQLiteDatabase db) throws IOException {
        if (db.getVersion() != 4) throw new IOException("Unsupported schema version");
        VaultV3Schema.verifyAtV4(db);
        verifyV4Objects(db);
    }

    private static void verifyV4Objects(SQLiteDatabase db) throws IOException {
        try {
            requireForeignKeys(db);
            verifyTables(db);
            verifyColumns(db);
            verifyIndexes(db);
            verifyForeignKeys(db);
            rejectTriggers(db);
            try (Cursor c = db.rawQuery("PRAGMA ignore_check_constraints", null)) {
                if (!c.moveToFirst() || c.getInt(0) != 0)
                    throw new IOException("SQLite CHECK constraints are disabled");
            }
            try (Cursor c = db.rawQuery("PRAGMA foreign_key_check", null)) {
                if (c.moveToFirst()) throw new IOException("Foreign key check failed");
            }
        } catch (IOException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new IOException("V4 schema verification failed");
        }
    }

    private static void verifyTables(SQLiteDatabase db) throws IOException {
        for (int i = 0; i < TABLES.length; i++) {
            try (Cursor c = db.rawQuery(
                    "SELECT type,sql FROM sqlite_master WHERE name=?",
                    new String[] { TABLES[i] })) {
                if (!c.moveToFirst() || !"table".equals(c.getString(0))
                        || !DDL[i].equals(c.getString(1)) || c.moveToNext())
                    throw new IOException("V4 table definition mismatch");
            }
        }
    }

    private static void verifyColumns(SQLiteDatabase db) throws IOException {
        for (String table : TABLES) {
            String[][] want = columns(table);
            int at = 0;
            try (Cursor c = db.rawQuery("PRAGMA table_info('" + table + "')", null)) {
                while (c.moveToNext()) {
                    if (at >= want.length) throw new IOException("V4 columns mismatch");
                    String[] w = want[at];
                    if (c.getInt(0) != at || !w[0].equals(c.getString(1))
                            || !w[1].equals(c.getString(2)) || c.getInt(3) != Integer.parseInt(w[2])
                            || !c.isNull(4) || c.getInt(5) != Integer.parseInt(w[3]))
                        throw new IOException("V4 columns mismatch");
                    at++;
                }
            }
            if (at != want.length) throw new IOException("V4 columns mismatch");
        }
    }

    private static String[][] columns(String t) {
        if (t.equals(TABLES[0])) return new String[][] {
            {"source_token","TEXT","1","1"}, {"candidate_identity_token","TEXT","0","0"},
            {"record_count","INTEGER","1","0"}, {"sealed_payload","BLOB","1","0"}
        };
        if (t.equals(TABLES[1])) return new String[][] {
            {"source_token","TEXT","1","1"}, {"catalog_token","TEXT","1","2"},
            {"sealed_payload","BLOB","1","0"}
        };
        if (t.equals(TABLES[2])) return new String[][] {
            {"source_token","TEXT","1","1"}, {"record_token","TEXT","1","2"},
            {"catalog_token","TEXT","1","0"}, {"sealed_payload","BLOB","1","0"}
        };
        if (t.equals(TABLES[3])) return new String[][] {
            {"source_token","TEXT","1","1"}, {"media_token","TEXT","1","2"},
            {"sealed_manifest","BLOB","1","0"}
        };
        return new String[][] {
            {"source_token","TEXT","1","1"}, {"media_token","TEXT","1","2"},
            {"chunk_no","INTEGER","1","3"}, {"sealed_chunk","BLOB","1","0"}
        };
    }

    private static void verifyIndexes(SQLiteDatabase db) throws IOException {
        for (String table : TABLES) {
            List<String> expected = expectedIndexes(table);
            List<String> actual = new ArrayList<>();
            try (Cursor c = db.rawQuery("PRAGMA index_list('" + table + "')", null)) {
                while (c.moveToNext()) {
                    String name = c.getString(1);
                    String origin = c.getString(3);
                    if (name == null || origin == null
                            || !name.startsWith("sqlite_autoindex_" + table + "_")
                            || c.getInt(2) != 1 || c.getInt(4) != 0)
                        throw new IOException("V4 index mismatch");
                    List<String> cols = indexColumns(db, name);
                    actual.add(origin + ":" + join(cols));
                }
            }
            Collections.sort(expected);
            Collections.sort(actual);
            if (!expected.equals(actual)) throw new IOException("V4 index mismatch");
        }
    }

    private static List<String> expectedIndexes(String t) {
        List<String> out = new ArrayList<>();
        if (t.equals(TABLES[0])) {
            out.add("pk:source_token"); out.add("u:candidate_identity_token");
        } else if (t.equals(TABLES[1])) {
            out.add("pk:source_token,catalog_token");
        } else if (t.equals(TABLES[2])) {
            out.add("pk:source_token,record_token"); out.add("u:source_token,catalog_token");
        } else if (t.equals(TABLES[3])) {
            out.add("pk:source_token,media_token");
        } else {
            out.add("pk:source_token,media_token,chunk_no");
        }
        return out;
    }

    private static List<String> indexColumns(SQLiteDatabase db, String name) throws IOException {
        List<String> cols = new ArrayList<>();
        try (Cursor c = db.rawQuery("PRAGMA index_info('" + name.replace("'", "''") + "')", null)) {
            while (c.moveToNext()) {
                if (c.getInt(0) != cols.size() || c.isNull(2))
                    throw new IOException("V4 index columns mismatch");
                cols.add(c.getString(2));
            }
        }
        return cols;
    }

    private static void verifyForeignKeys(SQLiteDatabase db) throws IOException {
        for (String table : TABLES) {
            List<String> actual = new ArrayList<>();
            Map<Integer,List<Fk>> groups = new HashMap<>();
            try (Cursor c = db.rawQuery("PRAGMA foreign_key_list('" + table + "')", null)) {
                while (c.moveToNext()) {
                    int id = c.getInt(0);
                    List<Fk> group = groups.get(id);
                    if (group == null) { group = new ArrayList<>(); groups.put(id, group); }
                    group.add(new Fk(c.getInt(1), c.getString(2), c.getString(3), c.getString(4),
                            c.getString(5), c.getString(6), c.getString(7)));
                }
            }
            for (List<Fk> group : groups.values()) actual.add(fkSignature(group));
            List<String> expected = expectedForeignKeys(table);
            Collections.sort(actual);
            Collections.sort(expected);
            if (!actual.equals(expected)) throw new IOException("V4 foreign keys mismatch");
        }
    }

    private static final class Fk {
        final int seq;
        final String table, from, to, update, delete, match;
        Fk(int s, String t, String f, String to, String u, String d, String m) {
            seq=s; table=t; from=f; this.to=to; update=u; delete=d; match=m;
        }
    }

    private static String fkSignature(List<Fk> rows) throws IOException {
        Collections.sort(rows, new Comparator<Fk>() {
            public int compare(Fk a, Fk b) { return a.seq - b.seq; }
        });
        Fk first = rows.get(0);
        StringBuilder b = new StringBuilder(first.table).append("|")
                .append(first.update).append("|").append(first.delete).append("|").append(first.match);
        for (int i=0;i<rows.size();i++) {
            Fk r=rows.get(i);
            if (r.seq!=i || !first.table.equals(r.table) || !first.update.equals(r.update)
                    || !first.delete.equals(r.delete) || !first.match.equals(r.match))
                throw new IOException("V4 foreign keys mismatch");
            b.append("|").append(r.from).append(">").append(r.to);
        }
        return b.toString();
    }

    private static List<String> expectedForeignKeys(String t) {
        List<String> out = new ArrayList<>();
        if (t.equals(TABLES[1])) {
            out.add(fk("source_evidence_v4","source_token>source_token"));
        } else if (t.equals(TABLES[2])) {
            out.add(fk("source_evidence_v4","source_token>source_token"));
            out.add(fk("catalog_evidence_v4","source_token>source_token",
                    "catalog_token>catalog_token"));
        } else if (t.equals(TABLES[3])) {
            out.add(fk("source_evidence_v4","source_token>source_token"));
        } else if (t.equals(TABLES[4])) {
            out.add(fk("media_object_v4","source_token>source_token",
                    "media_token>media_token"));
        }
        return out;
    }

    private static String fk(String table, String... pairs) {
        StringBuilder b = new StringBuilder(table).append("|NO ACTION|CASCADE|NONE");
        for (String pair : pairs) b.append("|").append(pair);
        return b.toString();
    }

    private static void rejectTriggers(SQLiteDatabase db) throws IOException {
        String sql = "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN ("
                + placeholders(TABLES.length) + ")";
        try (Cursor c = db.rawQuery(sql, TABLES)) {
            if (c.moveToFirst()) throw new IOException("Unexpected V4 trigger");
        }
    }

    private static void rejectPreexistingV4(SQLiteDatabase db) throws IOException {
        String list = placeholders(TABLES.length);
        String sql = "SELECT name FROM sqlite_master WHERE name IN (" + list
                + ") OR tbl_name IN (" + list + ")";
        String[] args = new String[TABLES.length * 2];
        System.arraycopy(TABLES,0,args,0,TABLES.length);
        System.arraycopy(TABLES,0,args,TABLES.length,TABLES.length);
        try (Cursor c = db.rawQuery(sql,args)) {
            if (c.moveToFirst()) throw new IOException("Preexisting V4 objects");
        }
    }

    private static String placeholders(int n) {
        StringBuilder b = new StringBuilder();
        for (int i=0;i<n;i++) { if (i>0) b.append(","); b.append("?"); }
        return b.toString();
    }

    private static String join(List<String> values) {
        StringBuilder b = new StringBuilder();
        for (int i=0;i<values.size();i++) {
            if (i>0) b.append(",");
            b.append(values.get(i));
        }
        return b.toString();
    }

    private static void requireForeignKeys(SQLiteDatabase db) throws IOException {
        try (Cursor c = db.rawQuery("PRAGMA foreign_keys", null)) {
            if (!c.moveToFirst() || c.getInt(0)!=1)
                throw new IOException("Foreign keys are disabled");
        }
    }
}
