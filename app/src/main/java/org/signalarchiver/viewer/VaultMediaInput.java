package org.signalarchiver.viewer;

import android.media.MediaDataSource;
import java.io.IOException;
import java.io.InputStream;
import java.util.function.BooleanSupplier;
import org.signalarchiver.viewer.store.Vault;

/** A single owner for either inline legacy bytes or the encrypted archive stream. */
final class VaultMediaInput extends MediaDataSource {
    private final Vault.Attachment attachment;
    private final BooleanSupplier cancelled;
    private boolean closed;

    VaultMediaInput(Vault.Attachment attachment, BooleanSupplier cancelled) {
        this.attachment = attachment;
        this.cancelled = cancelled;
    }

    @Override public synchronized long getSize() { return attachment.size; }

    @Override public synchronized int readAt(long position, byte[] buffer, int offset, int count)
            throws IOException {
        if (count < 0 || offset < 0 || offset > buffer.length - count || position < 0)
            throw new IOException("Invalid media read");
        if (count == 0) return 0;
        if (closed || cancelled.getAsBoolean() || position >= attachment.size) return -1;
        try {
            if (attachment.stream != null) return attachment.stream.readAt(position, buffer, offset, count);
            if (attachment.bytes == null) return -1;
            int n = (int) Math.min(count, attachment.bytes.length - position);
            if (n <= 0) return -1;
            System.arraycopy(attachment.bytes, (int) position, buffer, offset, n);
            return n;
        } catch (RuntimeException e) {
            throw new IOException("Archived media is unavailable", e);
        }
    }

    InputStream sequential() {
        return new InputStream() {
            private final byte[] single = new byte[1];
            private long position;
            @Override public int read() throws IOException {
                return read(single, 0, 1) < 0 ? -1 : single[0] & 255;
            }
            @Override public int read(byte[] b, int off, int len) throws IOException {
                int n = readAt(position, b, off, len);
                if (n > 0) position += n;
                return n;
            }
        };
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        attachment.close();
    }
}
