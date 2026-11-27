package com.signalarchiver.publish;

import java.io.IOException;
import java.io.OutputStream;
import java.util.List;

/**
 * Narrow, portable facade over one picked document tree.
 *
 * Contract (enforced by {@link PublishController}, asserted by the test double):
 *  - single-threaded; used only on the vault IO executor;
 *  - no create operation may reuse, overwrite, rename or move an existing document;
 *  - {@link #createDocument} returns the document actually created, with the display name the
 *    provider reports for it (which may differ from the requested name);
 *  - {@link #deleteDocument} returns {@code true} only if the document is observably gone
 *    afterwards, and must not delete anything else;
 *  - {@link #close()} never throws and must not delete anything.
 */
public interface TreeProvider extends AutoCloseable {

    String DIRECTORY_MIME = "vnd.android.document/directory";
    String FILE_MIME = "application/octet-stream";

    TreeRef root();

    List<ChildEntry> listChildren(TreeRef parent) throws IOException;

    ChildEntry createDocument(TreeRef parent, String displayName, String mimeType) throws IOException;

    OutputStream openOutputStream(ChildEntry document) throws IOException;

    boolean deleteDocument(String documentId) throws IOException;

    @Override
    void close();
}
