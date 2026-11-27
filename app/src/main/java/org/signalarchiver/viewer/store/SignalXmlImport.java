package org.signalarchiver.viewer.store;

import android.util.Xml;
import com.example.signalarchivereader.backup.LegacyLayoutReader;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import okio.ByteString;
import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserException;

/** Reads the historical plaintext Signal SMS export into source-local archive pages. */
final class SignalXmlImport {
    private static final int MAX_BYTES = 16 * 1024 * 1024;
    private static final int MAX_MESSAGES = 100_000;
    private static final int MAX_CHATS = 25_000;
    private static final int MAX_TEXT = 65536;

    private SignalXmlImport() {}

    static LegacyLayoutReader.Source read(InputStream source, LegacyLayoutReader.MessageSink target,
                                          BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        var digest = MessageDigest.getInstance("SHA-256");
        var input = new DigestInputStream(new BoundedInput(source, cancelled), digest);
        var parser = Xml.newPullParser();
        var chats = new HashMap<String, Long>();
        var titles = new HashMap<Long, String>();
        int rows = 0;
        int declared = -1;
        boolean closed = false;
        try {
            parser.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false);
            parser.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, true);
            parser.setInput(input, null);
            for (int event = parser.nextToken(); event != XmlPullParser.END_DOCUMENT; event = parser.nextToken()) {
                if (cancelled.getAsBoolean()) throw new IOException("Import cancelled");
                switch (event) {
                    case XmlPullParser.START_TAG -> {
                        require(parser.getNamespace().isEmpty() && parser.getAttributeCount() <= 20);
                        if (parser.getDepth() == 1) {
                            require(declared < 0 && "smses".equals(parser.getName()));
                            declared = (int) number(parser.getAttributeValue("", "count"), MAX_MESSAGES);
                            require(declared > 0);
                        } else {
                            require(parser.getDepth() == 2 && declared >= 0 && !closed
                                    && "sms".equals(parser.getName()) && rows < declared);
                            String address = parser.getAttributeValue("", "address");
                            String contact = parser.getAttributeValue("", "contact_name");
                            String body = parser.getAttributeValue("", "body");
                            require(address != null && !address.isBlank() && address.length() <= 128
                                    && body != null && body.length() <= MAX_TEXT);
                            require(contact == null || contact.length() <= 256);
                            long time = number(parser.getAttributeValue("", "date"), Long.MAX_VALUE);
                            long direction = number(parser.getAttributeValue("", "type"), 2);
                            require(direction == 1 || direction == 2);
                            Long thread = chats.get(address);
                            if (thread == null) {
                                require(chats.size() < MAX_CHATS);
                                thread = chats.size() + 1L;
                                chats.put(address, thread);
                                titles.put(thread, address);
                            }
                            if (contact != null && !contact.isBlank() && !"null".equals(contact)
                                    && address.equals(titles.get(thread))) {
                                titles.put(thread, contact);
                            }
                            // Plaintext contact/address evidence is display-only and scoped to this import.
                            String sender = direction == 1
                                    ? contact == null || contact.isBlank() || "null".equals(contact) ? address : contact
                                    : null;
                            target.accept(new LegacyLayoutReader.Message("xml-sms:" + (++rows), thread,
                                    time, time, direction == 1 ? 20 : 23, null, body, sender));
                        }
                    }
                    case XmlPullParser.END_TAG -> {
                        if (parser.getDepth() == 1) closed = true;
                    }
                    case XmlPullParser.COMMENT -> { }
                    case XmlPullParser.TEXT, XmlPullParser.IGNORABLE_WHITESPACE -> {
                        require(parser.isWhitespace());
                    }
                    default -> throw new IOException("Unsupported Signal XML structure");
                }
            }
        } catch (XmlPullParserException malformed) {
            // The original XML exporter can itself produce invalid XML. Never publish completed
            // rows from a malformed document and never surface parser text from the input.
            throw new IOException("Invalid Signal XML", malformed);
        }
        require(closed && rows == declared);
        return new LegacyLayoutReader.Source(ByteString.of(digest.digest()).hex(), List.of(), rows,
                List.of(), Map.copyOf(titles), Map.of(), 0, List.of(), null, List.of(),
                LegacyLayoutReader.ExportGap.IDENTITY);
    }

    private static long number(String value, long max) throws IOException {
        require(value != null && value.length() <= 19 && value.matches("[0-9]+"));
        try {
            long result = Long.parseLong(value);
            require(result <= max);
            return result;
        } catch (NumberFormatException malformed) {
            throw new IOException("Invalid Signal XML number", malformed);
        }
    }

    private static void require(boolean accepted) throws IOException {
        if (!accepted) throw new IOException("Invalid or unsupported Signal XML");
    }

    private static final class BoundedInput extends FilterInputStream {
        private int remaining = MAX_BYTES;
        private final BooleanSupplier cancelled;

        private BoundedInput(InputStream source, BooleanSupplier cancelled) {
            super(source);
            this.cancelled = cancelled;
        }

        @Override public int read() throws IOException {
            if (cancelled.getAsBoolean()) throw new IOException("Import cancelled");
            int value = super.read();
            if (value >= 0 && remaining-- == 0) throw new IOException("Signal XML exceeds 16 MiB");
            return value;
        }

        @Override public int read(byte[] buffer, int offset, int length) throws IOException {
            if (cancelled.getAsBoolean()) throw new IOException("Import cancelled");
            int count = super.read(buffer, offset, Math.min(length, remaining + 1));
            if (count > remaining) throw new IOException("Signal XML exceeds 16 MiB");
            if (count > 0) remaining -= count;
            return count;
        }
    }
}
