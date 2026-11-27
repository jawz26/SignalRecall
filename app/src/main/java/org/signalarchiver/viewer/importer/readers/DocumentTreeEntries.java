package org.signalarchiver.viewer.importer.readers;

import android.content.ContentResolver;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;
import org.signalarchiver.viewer.importer.ModernSnapshotLayout;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Read-only Storage Access Framework adapter for exactly one user-picked document tree.
 *
 * <p>The picker hands us a tree URI of the exact root form {@code content://authority/tree/id}.
 * A document URI that merely descends from a granted tree has a different shape and is
 * rejected here, so the selection is always the root the user actually picked.
 *
 * <p>Every document URI and child-listing URI is anchored to that tree through
 * {@link DocumentsContract#buildDocumentUriUsingTree} or
 * {@link DocumentsContract#buildChildDocumentsUriUsingTree}. Document IDs stay opaque:
 * no path is assembled from a display name and {@code _data} is never queried.
 *
 * <p>Scope note: this adapter enforces structural invariants only (single matching root
 * row, nonempty fields, no repeated or cyclic IDs, bounded listing). Provider membership
 * and the read grant itself are enforced by the platform DocumentsProvider tree grant;
 * this class does not independently validate a hostile provider.
 *
 * <p>Instances are immutable; {@link #children()} re-queries and returns fresh references,
 * so the reviewed layout may retain them.
 */
public final class DocumentTreeEntries implements ModernSnapshotLayout.Entry {

    private static final String[] PROJECTION = {
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE
    };

    /** Path segment that marks the tree-root URI form, per the DocumentsContract URI contract. */
    private static final String TREE_SEGMENT = "tree";
    private static final String CONTENT_SCHEME = "content";

    private final ContentResolver resolver;
    private final Uri treeUri;
    private final String documentId;
    private final String name;
    private final boolean directory;
    /** Immutable document IDs from the selected root down to this node, inclusive. */
    private final List<String> ancestorIds;

    private DocumentTreeEntries(ContentResolver resolver, Uri treeUri, String documentId,
                                String name, boolean directory, List<String> ancestorIds) {
        this.resolver = resolver;
        this.treeUri = treeUri;
        this.documentId = documentId;
        this.name = name;
        this.directory = directory;
        this.ancestorIds = ancestorIds;
    }

    /**
     * Resolves the root document of a tree selection.
     *
     * @throws IOException if the selection is not a picker tree root URI, the provider
     *                     fails, or the root row is missing, ambiguous, mismatched or not
     *                     a directory
     */
    public static DocumentTreeEntries selected(ContentResolver resolver, Uri selectedTree)
            throws IOException {
        Objects.requireNonNull(resolver, "resolver");
        Objects.requireNonNull(selectedTree, "selectedTree");
        requirePickerTreeSelection(selectedTree);

        final String rootId;
        try {
            rootId = DocumentsContract.getTreeDocumentId(selectedTree);
        } catch (RuntimeException e) {
            throw new IOException("Not a document tree selection");
        }
        if (rootId == null || rootId.isEmpty()) {
            throw new IOException("Not a document tree selection");
        }
        final Uri rootUri;
        try {
            rootUri = DocumentsContract.buildDocumentUriUsingTree(selectedTree, rootId);
        } catch (RuntimeException e) {
            throw new IOException("Not a document tree selection");
        }

        try (Cursor cursor = query(resolver, rootUri)) {
            if (cursor.getCount() != 1 || !cursor.moveToFirst()) {
                throw new IOException("Tree root must resolve to exactly one document");
            }
            int idIndex = column(cursor, DocumentsContract.Document.COLUMN_DOCUMENT_ID);
            int nameIndex = column(cursor, DocumentsContract.Document.COLUMN_DISPLAY_NAME);
            int mimeIndex = column(cursor, DocumentsContract.Document.COLUMN_MIME_TYPE);
            String id = requireNonEmpty(cursor.getString(idIndex));
            String rootName = requireNonEmpty(cursor.getString(nameIndex));
            String mimeType = requireNonEmpty(cursor.getString(mimeIndex));
            if (!rootId.equals(id)) {
                throw new IOException("Tree root must resolve to exactly one document");
            }
            if (!DocumentsContract.Document.MIME_TYPE_DIR.equals(mimeType)) {
                throw new IOException("Tree root is not a directory");
            }
            return new DocumentTreeEntries(resolver, selectedTree, id, rootName, true,
                    Collections.singletonList(id));
        } catch (RuntimeException e) {
            throw new IOException("Invalid provider result");
        }
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public boolean directory() {
        return directory;
    }

    /**
     * Lists the direct children the provider returns for this directory.
     *
     * @throws IOException if this is not a directory, the provider fails or returns an
     *                     invalid row, a document ID repeats, a child ID equals this
     *                     directory or an ancestor (cycle), or the listing exceeds
     *                     {@link ModernSnapshotLayout#MAX_ENTRIES}
     */
    @Override
    public List<DocumentTreeEntries> children() throws IOException {
        if (!directory) {
            throw new IOException("Not a directory");
        }
        final Uri childrenUri =
                DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, documentId);
        final List<DocumentTreeEntries> listed = new ArrayList<>();
        final Set<String> seenIds = new HashSet<>();
        try (Cursor cursor = query(resolver, childrenUri)) {
            int idIndex = column(cursor, DocumentsContract.Document.COLUMN_DOCUMENT_ID);
            int nameIndex = column(cursor, DocumentsContract.Document.COLUMN_DISPLAY_NAME);
            int mimeIndex = column(cursor, DocumentsContract.Document.COLUMN_MIME_TYPE);
            // No getCount(): enumeration may be unbounded, so bound by rows actually read.
            while (cursor.moveToNext()) {
                if (listed.size() >= ModernSnapshotLayout.MAX_ENTRIES) {
                    throw new IOException("Directory listing too large");
                }
                String id = requireNonEmpty(cursor.getString(idIndex));
                String childName = requireNonEmpty(cursor.getString(nameIndex));
                String mimeType = requireNonEmpty(cursor.getString(mimeIndex));
                if (!seenIds.add(id)) {
                    throw new IOException("Duplicate document ID in listing");
                }
                if (ancestorIds.contains(id)) {
                    throw new IOException("Directory cycle in listing");
                }
                boolean childDirectory =
                        DocumentsContract.Document.MIME_TYPE_DIR.equals(mimeType);
                List<String> childAncestors = new ArrayList<>(ancestorIds);
                childAncestors.add(id);
                listed.add(new DocumentTreeEntries(resolver, treeUri, id, childName,
                        childDirectory, Collections.unmodifiableList(childAncestors)));
            }
        } catch (RuntimeException e) {
            throw new IOException("Invalid provider result");
        }
        return Collections.unmodifiableList(listed);
    }

    /**
     * Opens this file entry. The caller owns the returned stream and must close it.
     *
     * @throws IOException if this is a directory, permission is denied, the document is
     *                     unavailable, or the provider returns no stream
     */
    public InputStream open() throws IOException {
        if (directory) {
            throw new IOException("Not a file");
        }
        final Uri documentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, documentId);
        final InputStream stream;
        try {
            stream = resolver.openInputStream(documentUri);
        } catch (FileNotFoundException e) {
            throw new IOException("Document not available");
        } catch (SecurityException e) {
            throw new IOException("Permission denied opening document");
        } catch (RuntimeException e) {
            throw new IOException("Provider failed to open document");
        }
        if (stream == null) {
            throw new IOException("Provider returned no stream");
        }
        return stream;
    }

    /**
     * Accepts only the exact picker tree-root form: {@code content} scheme, nonempty
     * authority, recognized tree URI, and exactly two path segments {@code /tree/id}.
     * A tree/document descendant URI has extra segments and is refused.
     */
    private static void requirePickerTreeSelection(Uri selectedTree) throws IOException {
        if (!CONTENT_SCHEME.equals(selectedTree.getScheme())) {
            throw new IOException("Not a document tree selection");
        }
        String authority = selectedTree.getAuthority();
        if (authority == null || authority.isEmpty()) {
            throw new IOException("Not a document tree selection");
        }
        if (selectedTree.getEncodedQuery() != null
                || selectedTree.getEncodedFragment() != null) {
            throw new IOException("Not a document tree selection");
        }
        String encodedPath = selectedTree.getEncodedPath();
        String treePrefix = "/" + TREE_SEGMENT + "/";
        if (encodedPath == null || !encodedPath.startsWith(treePrefix)) {
            throw new IOException("Not a document tree selection");
        }
        String encodedTreeId = encodedPath.substring(treePrefix.length());
        if (encodedTreeId.isEmpty() || encodedTreeId.indexOf('/') >= 0) {
            throw new IOException("Not a document tree selection");
        }
    }

    private static Cursor query(ContentResolver resolver, Uri uri) throws IOException {
        final Cursor cursor;
        try {
            cursor = resolver.query(uri, PROJECTION, null, null, null);
        } catch (SecurityException e) {
            throw new IOException("Permission denied reading document tree");
        } catch (RuntimeException e) {
            throw new IOException("Provider query failed");
        }
        if (cursor == null) {
            throw new IOException("Provider returned no cursor");
        }
        return cursor;
    }

    private static int column(Cursor cursor, String columnName) throws IOException {
        int index = cursor.getColumnIndex(columnName);
        if (index < 0) {
            throw new IOException("Provider omitted a required column");
        }
        return index;
    }

    private static String requireNonEmpty(String value) throws IOException {
        if (value == null || value.isEmpty()) {
            throw new IOException("Provider returned an invalid document");
        }
        return value;
    }
}
