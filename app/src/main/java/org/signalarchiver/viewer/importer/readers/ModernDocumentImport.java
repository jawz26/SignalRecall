package org.signalarchiver.viewer.importer.readers;

import com.example.signalarchivereader.backup.ModernSnapshotKeys;
import org.signalarchiver.viewer.importer.ModernSnapshotLayout;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * App-side authenticated source opening for one modern on-device snapshot.
 *
 * <p>Opens the vetted metadata and main entries of the layout through the existing
 * {@link DocumentTreeEntries} adapter, derives the local stream keys with
 * {@link ModernSnapshotKeys}, and hands the main ciphertext to
 * {@link ModernEncryptedStream}, which authenticates the whole encrypted snapshot before
 * any frame is read. This class therefore never consumes unauthenticated bytes.
 *
 * <p>Nothing here touches the vault, SQL or the whole backup parser. The returned backup
 * ID is opaque; no account identity is claimed and it is retained only on success.
 *
 * <p>Callback contract: the supplied consumer receives defensive copies of each payload.
 * The caller must not commit those payloads until this method has returned
 * {@link AuthenticatedMain} successfully; on any failure no result is handed back and no
 * further callbacks are delivered.
 */
public final class ModernDocumentImport {

    /** Whole metadata message bound; overlong input is detected one byte past this. */
    private static final int MAX_METADATA_BYTES = 4096;

    private static final int KEY_LENGTH = 32;

    private ModernDocumentImport() {
    }

    /** Narrow, checked stream source seam so host fixtures can reuse the same read body. */
    interface SourceOpener {
        InputStream open() throws IOException;
    }

    /** Immutable success value; the backup ID is copied in on access only. */
    public static final class AuthenticatedMain {
        private final String sourceSha256;
        private final byte[] backupId;

        private AuthenticatedMain(String sourceSha256, byte[] backupId) {
            this.sourceSha256 = sourceSha256;
            this.backupId = backupId;
        }

        public String sourceSha256() {
            return sourceSha256;
        }

        public byte[] backupId() {
            return backupId == null ? null : backupId.clone();
        }
    }

    /**
     * Authenticates the snapshot's main ciphertext and returns its source digest and opaque ID.
     *
     * @throws IOException if the layout is not from the document tree, the selected entries
     *                     fail, metadata is missing or over {@link #MAX_METADATA_BYTES},
     *                     key derivation fails, or the work is cancelled
     * @throws ModernEncryptedStream.StreamException if the encrypted main cannot be
     *                     authenticated or decoded
     */
    public static AuthenticatedMain read(ModernSnapshotLayout.Snapshot snapshot, char[] recoveryKey,
                                         Path spoolParent, ModernEncryptedStream.Consumer consumer,
                                         java.util.function.BooleanSupplier cancelled)
            throws IOException, ModernEncryptedStream.StreamException {
        Objects.requireNonNull(snapshot, "snapshot");
        ModernSnapshotLayout.Entry metadataEntry = snapshot.metadata();
        ModernSnapshotLayout.Entry mainEntry = snapshot.main();
        if (!(metadataEntry instanceof DocumentTreeEntries)
                || !(mainEntry instanceof DocumentTreeEntries)) {
            throw new IOException("Snapshot layout not from document tree");
        }
        final DocumentTreeEntries metadataTree = (DocumentTreeEntries) metadataEntry;
        final DocumentTreeEntries mainTree = (DocumentTreeEntries) mainEntry;
        return read(new SourceOpener() {
            @Override
            public InputStream open() throws IOException {
                return metadataTree.open();
            }
        }, new SourceOpener() {
            @Override
            public InputStream open() throws IOException {
                return mainTree.open();
            }
        }, recoveryKey, spoolParent, consumer, cancelled);
    }

    /** Shared read body; package-visible for host verification with exact fixtures. */
    static AuthenticatedMain read(SourceOpener metadataSource, SourceOpener mainSource,
                                  char[] recoveryKey, Path spoolParent,
                                  ModernEncryptedStream.Consumer consumer,
                                  BooleanSupplier cancelled)
            throws IOException, ModernEncryptedStream.StreamException {
        Objects.requireNonNull(metadataSource, "metadataSource");
        Objects.requireNonNull(mainSource, "mainSource");
        Objects.requireNonNull(spoolParent, "spoolParent");
        Objects.requireNonNull(consumer, "consumer");
        if (recoveryKey == null) {
            throw new IOException("Invalid recovery key");
        }
        if (!Files.isDirectory(spoolParent)) {
            throw new IOException("Spool parent is not a directory");
        }
        checkCancelled(cancelled);

        char[] keyCopy = null;
        byte[] metadata = null;
        byte[] aes = null;
        byte[] mac = null;
        byte[] backupId = null;
        ModernSnapshotKeys keys = null;
        ModernEncryptedStream stream = null;
        InputStream mainInput = null;
        try {
            keyCopy = recoveryKey.clone();

            try {
                metadata = readMetadata(metadataSource, cancelled);
            } catch (IOException | SecurityException e) {
                throw new ModernImportFailure(ModernImportFailure.Stage.FOLDER, e);
            }
            checkCancelled(cancelled);

            try {
                keys = ModernSnapshotKeys.derive(metadata, keyCopy);
            } catch (Exception e) {
                throw new ModernImportFailure(ModernImportFailure.Stage.METADATA, e);
            }
            wipe(metadata);
            metadata = null;
            wipeChars(keyCopy);
            keyCopy = null;

            aes = keys.aesKey();
            mac = keys.hmacKey();
            backupId = keys.backupId();
            closeQuietly(keys);
            keys = null;

            if (aes == null || aes.length != KEY_LENGTH || mac == null || mac.length != KEY_LENGTH) {
                throw new IOException("Derived keys unusable");
            }
            checkCancelled(cancelled);

            try {
                mainInput = mainSource.open();
            } catch (IOException | SecurityException e) {
                throw new ModernImportFailure(ModernImportFailure.Stage.FOLDER, e);
            }
            if (mainInput == null) {
                throw new ModernImportFailure(ModernImportFailure.Stage.FOLDER, null);
            }
            InputStream guardedInput = new CancellableSource(mainInput, cancelled);
            stream = ModernEncryptedStream.open(guardedInput, spoolParent, aes, mac);
            checkCancelled(cancelled);

            GuardedConsumer guardedConsumer = new GuardedConsumer(consumer, cancelled);
            stream.readAll(guardedConsumer);
            if (guardedConsumer.cancelledObserved) {
                throw new IOException("Cancelled");
            }

            String sha = stream.authenticatedSourceSha256();
            checkCancelled(cancelled);

            AuthenticatedMain result = new AuthenticatedMain(sha, backupId);
            backupId = null;
            return result;
        } finally {
            closeQuietly(keys);
            closeQuietly(stream);
            closeQuietly(mainInput);
            wipe(metadata);
            wipe(aes);
            wipe(mac);
            wipe(backupId);
            wipeChars(keyCopy);
        }
    }

    private static byte[] readMetadata(SourceOpener opener, BooleanSupplier cancelled)
            throws IOException {
        InputStream in = opener.open();
        if (in == null) {
            throw new IOException("Metadata unavailable");
        }
        try {
            return readBounded(in, MAX_METADATA_BYTES, cancelled);
        } finally {
            closeQuietly(in);
        }
    }

    /** Reads at most {@code max + 1} bytes; more than {@code max} fails before truncation. */
    private static byte[] readBounded(InputStream in, int max, BooleanSupplier cancelled)
            throws IOException {
        byte[] buffer = new byte[Math.min(max, 512)];
        byte[] chunk = new byte[1024];
        int size = 0;
        try {
            while (true) {
                checkCancelled(cancelled);
                int room = max + 1 - size;
                if (room <= 0) {
                    throw new IOException("Metadata too large");
                }
                int want = Math.min(chunk.length, room);
                int n = in.read(chunk, 0, want);
                if (n < 0) {
                    break;
                }
                if (n == 0) {
                    // Provider progress is zero: take exactly one byte rather than spin.
                    checkCancelled(cancelled);
                    int one = in.read();
                    if (one < 0) {
                        break;
                    }
                    chunk[0] = (byte) one;
                    n = 1;
                }
                if (size + n > buffer.length) {
                    int cap = Math.min(max + 1, Math.max(buffer.length * 2, size + n));
                    byte[] grown = new byte[cap];
                    System.arraycopy(buffer, 0, grown, 0, size);
                    wipe(buffer);
                    buffer = grown;
                }
                System.arraycopy(chunk, 0, buffer, size, n);
                size += n;
                if (size > max) {
                    throw new IOException("Metadata too large");
                }
            }
            byte[] result = new byte[size];
            System.arraycopy(buffer, 0, result, 0, size);
            return result;
        } catch (IOException e) {
            wipe(buffer);
            throw e;
        } finally {
            wipe(chunk);
            wipe(buffer);
        }
    }

    private static void checkCancelled(BooleanSupplier cancelled) throws IOException {
        if (cancelled != null && cancelled.getAsBoolean()) {
            throw new IOException("Cancelled");
        }
    }

    private static void closeQuietly(AutoCloseable closeable) {
        if (closeable == null) {
            return;
        }
        try {
            closeable.close();
        } catch (Exception ignored) {
            // Cleanup only; the primary outcome (success or original failure) is preserved.
        }
    }

    private static void wipe(byte[] value) {
        if (value != null) {
            Arrays.fill(value, (byte) 0);
        }
    }

    private static void wipeChars(char[] value) {
        if (value != null) {
            Arrays.fill(value, '\0');
        }
    }

    /** Cancellation-aware view of the provider stream, never returning a zero-length read. */
    private static final class CancellableSource extends FilterInputStream {
        private final BooleanSupplier cancelled;

        CancellableSource(InputStream in, BooleanSupplier cancelled) {
            super(in);
            this.cancelled = cancelled;
        }

        @Override
        public int read() throws IOException {
            check();
            return super.read();
        }

        @Override
        public int read(byte[] b) throws IOException {
            return read(b, 0, b.length);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            check();
            int n = super.read(b, off, len);
            if (n != 0 || len == 0) {
                return n;
            }
            check();
            int one = super.read();
            if (one < 0) {
                return -1;
            }
            b[off] = (byte) one;
            return 1;
        }

        private void check() throws IOException {
            if (cancelled != null && cancelled.getAsBoolean()) {
                throw new IOException("Cancelled");
            }
        }
    }

    /** Checks cancellation before each observer callback and forwards private copies. */
    private static final class GuardedConsumer implements ModernEncryptedStream.Consumer {
        private final ModernEncryptedStream.Consumer delegate;
        private final BooleanSupplier cancelled;
        private boolean cancelledObserved;

        GuardedConsumer(ModernEncryptedStream.Consumer delegate, BooleanSupplier cancelled) {
            this.delegate = delegate;
            this.cancelled = cancelled;
        }

        @Override
        public void onBackupInfo(byte[] info) throws ModernEncryptedStream.StreamException {
            if (isCancelled()) {
                return;
            }
            delegate.onBackupInfo(info == null ? null : info.clone());
        }

        @Override
        public void onFrame(byte[] frame) throws ModernEncryptedStream.StreamException {
            if (isCancelled()) {
                return;
            }
            delegate.onFrame(frame == null ? null : frame.clone());
        }

        private boolean isCancelled() {
            if (cancelledObserved) {
                return true;
            }
            if (cancelled != null && cancelled.getAsBoolean()) {
                cancelledObserved = true;
                return true;
            }
            return false;
        }
    }
}
