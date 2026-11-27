package com.example.signalarchivereader.backup;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Streams a text projection from legacy v0/v1 backups. Source SQL is parsed as data. */
public final class LegacyPreview {
    private LegacyPreview() {}

    public interface Sink {
        /** The key is local to this source. Stage writes until read() completes successfully. */
        void message(String chatKey, long timestamp, String body) throws IOException;
    }

    public static final class Result {
        public final long messages;
        public final long skippedFrames;
        public final long skippedBinary;

        private Result(long messages, long skippedFrames, long skippedBinary) {
            this.messages = messages;
            this.skippedFrames = skippedFrames;
            this.skippedBinary = skippedBinary;
        }
    }

    private static final OutputStream DISCARD = new OutputStream() {
        @Override public void write(int value) {}
        @Override public void write(byte[] bytes, int start, int length) {}
    };

    /** Consumes the input through the authenticated end marker and rejects trailing bytes. */
    public static Result read(InputStream input, String passphrase, Sink sink) throws IOException {
        Tables tables = new Tables();
        long messages = 0, skipped = 0, binary = 0;
        try (SignalBackupInput backup = new SignalBackupInput(input, passphrase)) {
            for (long index = 0; index < 20_000_000L; index++) {
                if (Thread.currentThread().isInterrupted()) throw new IOException("Import cancelled");
                BackupFrame frame = backup.readFrame();
                switch (frame.kind) {
                    case END:
                        if (input.read() != -1) throw new BackupException("Unexpected data after end marker");
                        return new Result(messages, skipped, binary);
                    case HEADER:
                        throw new BackupException("Unexpected second backup header");
                    case STATEMENT:
                        if (tables.project(frame.statement, sink)) messages++;
                        else skipped++;
                        break;
                    case ATTACHMENT:
                    case STICKER:
                    case AVATAR:
                        backup.readBinaryTo(DISCARD, frame.binary.length);
                        binary++;
                        break;
                    default:
                        skipped++;
                }
            }
            throw new BackupException("Backup record limit exceeded");
        }
    }

    private static final String IDENT = "(?:[a-zA-Z_][a-zA-Z_0-9]*|\"[a-zA-Z_][a-zA-Z_0-9]*\"|\\[[a-zA-Z_][a-zA-Z_0-9]*\\]|[\\x60][a-zA-Z_][a-zA-Z_0-9]*[\\x60])";
    private static final Pattern CREATE = Pattern.compile("^\\s*CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?("+IDENT+")\\s*\\(", Pattern.CASE_INSENSITIVE);
    private static final Pattern INSERT = Pattern.compile("^\\s*INSERT\\s+INTO\\s+("+IDENT+")\\s*(?:\\(([^()]*)\\)\\s*)?VALUES\\s*\\(([?,\\s]*)\\)\\s*;?\\s*$", Pattern.CASE_INSENSITIVE);
    private static final Pattern COLUMN = Pattern.compile("^("+IDENT+")(?=\\s|\\(|$)", Pattern.CASE_INSENSITIVE);
    private static final Pattern NAME = Pattern.compile(IDENT);

    /** The legacy exporter emits schema DDL followed by positional INSERT templates. */
    static final class Tables {
        private final Map<String, List<String>> schemas = new HashMap<>(3);
        private String previousSql;
        private Mapping previousMapping;

        boolean project(BackupFrame.Statement statement, Sink sink) throws IOException {
            String sql = statement.sql;
            if (sql == null) return false;
            if (sql.length() > 64 * 1024) throw new BackupException("Unsupported SQL template length");
            if (!sql.equals(previousSql)) {
                previousMapping = classify(sql);
                previousSql = sql;
            }
            return previousMapping != null && previousMapping.emit(statement.parameters, sink);
        }

        private Mapping classify(String sql) throws IOException {
            Matcher create = CREATE.matcher(sql);
            if (create.find()) {
                String table = identifier(create.group(1));
                if (messageTable(table)) {
                    List<String> cols = declaredColumns(sql, create.end());
                    if (schemas.put(table, cols) != null) throw new BackupException("Duplicate message table schema");
                }
                return null;
            }
            Matcher insert = INSERT.matcher(sql);
            if (!insert.matches()) return null;
            String table = identifier(insert.group(1));
            if (!messageTable(table)) return null;
            List<String> cols = schemas.get(table);
            if (insert.group(2) != null) {
                cols = new ArrayList<>();
                for (String column : insert.group(2).split(",", -1)) {
                    String name = column.trim();
                    if (!NAME.matcher(name).matches() || cols.size() >= 512) return null;
                    cols.add(identifier(name));
                }
            }
            if (cols == null || cols.isEmpty() || new HashSet<>(cols).size() != cols.size()) return null;
            String[] bindings = insert.group(3).split(",", -1);
            if (bindings.length != cols.size()) return null;
            for (String binding : bindings) if (!binding.trim().equals("?")) return null;
            return new Mapping(cols);
        }
    }

    private static boolean messageTable(String table) {
        return table.equals("message") || table.equals("sms") || table.equals("mms");
    }

    private static String identifier(String text) {
        char first = text.charAt(0);
        if (first == '"' || first == '[' || first == 96) text = text.substring(1, text.length() - 1);
        return text.toLowerCase(Locale.ROOT);
    }

    // Split declarations at top-level commas, respecting quoted defaults and nested constraints.
    // Unsupported DDL invalidates the source instead of guessing a positional mapping.
    private static List<String> declaredColumns(String sql, int start) throws BackupException {
        List<String> result = new ArrayList<>();
        int depth = 0;
        char quote = 0;
        for (int i = start; i < sql.length(); i++) {
            char c = sql.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    if (i + 1 < sql.length() && sql.charAt(i + 1) == quote) i++;
                    else quote = 0;
                }
                continue;
            }
            if (c == '\'' || c == '"' || c == 96 || c == '[') {
                quote = c == '[' ? ']' : c;
            } else if (c == '(') {
                depth++;
            } else if (c == ')' && depth > 0) {
                depth--;
            } else if (depth == 0 && (c == ',' || c == ')')) {
                Matcher column = COLUMN.matcher(sql.substring(start, i).trim());
                if (!column.find()) throw new BackupException("Unsupported message table definition");
                String name = identifier(column.group(1));
                if (!name.equals("primary") && !name.equals("foreign") && !name.equals("check")
                        && !name.equals("constraint") && !name.equals("unique")) {
                    if (result.size() >= 512 || result.contains(name)) throw new BackupException("Ambiguous message table definition");
                    result.add(name);
                }
                if (c == ')') return result;
                start = i + 1;
            }
        }
        throw new BackupException("Incomplete message table definition");
    }

    private static final class Mapping {
        private final int count, thread, body, sent, received, date;
        Mapping(List<String> columns) {
            count = columns.size();
            thread = columns.indexOf("thread_id");
            body = columns.indexOf("body");
            sent = columns.indexOf("date_sent");
            received = columns.indexOf("date_received");
            date = columns.indexOf("date");
        }

        boolean emit(List<BackupFrame.SqlParameter> values, Sink sink) throws IOException {
            if (values.size() != count) throw new BackupException("Message row does not match its placeholders");
            if (thread < 0 || body < 0 || values.get(body).type != BackupFrame.SqlParameter.Type.STRING) return false;
            String text = (String) values.get(body).value;
            long chat = integer(values, thread);
            long timestamp = integer(values, sent);
            if (timestamp <= 0) timestamp = integer(values, received);
            if (timestamp <= 0) timestamp = integer(values, date);
            if (chat < 0 || timestamp < 0 || text.isEmpty()) return false;
            sink.message(Long.toString(chat), timestamp, text);
            return true;
        }

        private static long integer(List<BackupFrame.SqlParameter> row, int index) {
            return index >= 0 && row.get(index).type == BackupFrame.SqlParameter.Type.INTEGER
                    ? (Long) row.get(index).value : -1;
        }
    }
}
