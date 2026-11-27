package com.signalarchiver.publish;

import java.io.IOException;
import java.io.InputStream;

/**
 * Tree-only capabilities required by {@link TreePublisher}.
 *
 * <p>This extends, rather than changes, {@link TreeProvider}, so existing single-file provider
 * implementations and their test doubles remain source-compatible.
 */
public interface TreePublishProvider extends TreeProvider {

    /**
     * Opens the exact document for reading.
     */
    InputStream openInputStream(ChildEntry document) throws IOException;

    /**
     * Renames one existing document in place under the same parent, without overwriting another
     * document. Returns the identity/name the provider reports for the renamed document.
     */
    ChildEntry renameDocument(String documentId, String newDisplayName) throws IOException;
}
