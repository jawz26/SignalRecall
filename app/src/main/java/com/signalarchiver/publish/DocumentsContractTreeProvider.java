package com.signalarchiver.publish;

import android.content.ContentResolver;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;

import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * SAF implementation of {@link TreeProvider} over exactly one ACTION_OPEN_DOCUMENT_TREE result.
 * The tree URI scopes every query and write.
 */
public final class DocumentsContractTreeProvider implements TreePublishProvider {

    private static final String[] PROJECTION = {
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE
    };

    private final ContentResolver resolver;
    private final Uri treeUri;
    private final String treeDocumentId;

    public DocumentsContractTreeProvider(ContentResolver resolver, Uri treeUri) {
        this.resolver = Objects.requireNonNull(resolver, "resolver");
        this.treeUri = Objects.requireNonNull(treeUri, "treeUri");
        this.treeDocumentId = DocumentsContract.getTreeDocumentId(treeUri);
    }



    @Override
    public TreeRef root() {
        return new TreeRef(treeDocumentId);
    }

    @Override
    public List<ChildEntry> listChildren(TreeRef parent) throws IOException {
        final Uri childrenUri =
                DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parent.documentId());
        final List<ChildEntry> out = new ArrayList<>();
        try (Cursor cursor = resolver.query(childrenUri, PROJECTION, null, null, null)) {
            if (cursor == null) {
                throw new IOException("child query returned no cursor");
            }
            while (cursor.moveToNext()) {
                final String id = cursor.getString(0);
                final String name = cursor.getString(1);
                final String mime = cursor.getString(2);
                if (id == null || name == null) {
                    continue;
                }
                out.add(new ChildEntry(id, name, mime == null ? "" : mime));
            }
        } catch (SecurityException | IllegalArgumentException e) {
            throw new IOException("child listing failed", e);
        }
        return List.copyOf(out);
    }

    @Override
    public ChildEntry createDocument(TreeRef parent, String displayName, String mimeType)
            throws IOException {
        final Uri parentUri =
                DocumentsContract.buildDocumentUriUsingTree(treeUri, parent.documentId());
        final Uri created;
        try {
            created = DocumentsContract.createDocument(resolver, parentUri, mimeType, displayName);
        } catch (SecurityException | IllegalArgumentException e) {
            throw new IOException("createDocument failed", e);
        }
        if (created == null) {
            throw new IOException("createDocument returned null");
        }
        final String documentId;
        try {
            documentId = DocumentsContract.getDocumentId(created);
        } catch (IllegalArgumentException e) {
            throw new IOException("created uri carried no document id", e);
        }
        // The controller re-lists and compares the reported display name; do not normalise here.
        return describe(created);
    }

    @Override
    public OutputStream openOutputStream(ChildEntry document) throws IOException {
        final Uri documentUri =
                DocumentsContract.buildDocumentUriUsingTree(treeUri, document.documentId());
        try {
            final OutputStream out = resolver.openOutputStream(documentUri, "w");
            if (out == null) {
                throw new IOException("openOutputStream returned null");
            }
            return out;
        } catch (SecurityException | IllegalArgumentException e) {
            throw new IOException("openOutputStream failed", e);
        }
    }

    @Override public java.io.InputStream openInputStream(ChildEntry document) throws IOException {
        var in = resolver.openInputStream(DocumentsContract.buildDocumentUriUsingTree(treeUri, document.documentId()));
        if (in == null) throw new IOException("Cannot read published file");
        return in;
    }

    @Override public ChildEntry renameDocument(String id, String name) throws IOException {
        Uri old = DocumentsContract.buildDocumentUriUsingTree(treeUri, id);
        Uri renamed = DocumentsContract.renameDocument(resolver, old, name);
        if (renamed == null) throw new IOException("Provider did not publish backup");
        return describe(renamed);
    }

    private ChildEntry describe(Uri document) throws IOException {
        try (Cursor row = resolver.query(document, PROJECTION, null, null, null)) {
            if (row == null || !row.moveToFirst()) throw new IOException("Missing document metadata");
            return new ChildEntry(row.getString(0), row.getString(1), row.getString(2));
        }
    }

    @Override
    public boolean deleteDocument(String documentId) throws IOException {
        final Uri documentUri =
                DocumentsContract.buildDocumentUriUsingTree(treeUri, documentId);
        try {
            return DocumentsContract.deleteDocument(resolver, documentUri);
        } catch (SecurityException | IllegalArgumentException e) {
            throw new IOException("deleteDocument failed", e);
        }
    }

    @Override
    public void close() {
        // Nothing to release: the resolver is owned by the caller and the tree grant outlives us.
    }
}
