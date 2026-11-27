package com.signalarchiver.publish;

import com.signalarchiver.publish.TreePublishException.Cleanup;
import com.signalarchiver.publish.TreePublishException.Failure;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Publishes one pre-verified app-private SignalBackups candidate into an explicit, writable tree.
 *
 * <p>Only one same-parent rename is attempted: the private staging directory becomes exactly
 * {@code SignalBackups}. The method returns only after every produced file has been closed,
 * re-read, size-checked and SHA-256 checked, and the complete rooted tree has been verified.
 */
public final class TreePublisher {

    private static final String FINAL_NAME = "SignalBackups";
    private static final String STAGE_PREFIX = ".signalarchiver-stage-";
    private static final int BUFFER_SIZE = 64 * 1024;
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    public TreePublishResult publish(TreePublishRequest request) throws TreePublishException {
        Objects.requireNonNull(request, "request");

        if (!request.consent().granted()) {
            throw new TreePublishException(Failure.CONSENT_DENIED, Cleanup.NOT_STARTED, null, null);
        }
        if (!request.gate().isActive()) {
            throw new TreePublishException(Failure.CANCELLED, Cleanup.NOT_STARTED, null, null);
        }

        final List<CandidateFile> files;
        try {
            files = validateCandidate(request.candidate());
        } catch (RuntimeException e) {
            throw new TreePublishException(Failure.INVALID_CANDIDATE, Cleanup.NOT_STARTED, null, e);
        }
        if (!request.gate().isActive()) {
            throw new TreePublishException(Failure.CANCELLED, Cleanup.NOT_STARTED, null, null);
        }

        TreePublishProvider provider = null;
        Stage stage = null;
        boolean stageCreateUncertain = false;
        boolean renameStarted = false;
        try {
            provider = request.factory().open();
            TreeRef destination = request.destination();

            List<ChildEntry> rootBefore = provider.listChildren(destination);
            if (containsFinalName(rootBefore)) {
                throw abort(Failure.DESTINATION_HAS_SIGNAL_BACKUPS);
            }
            if (!request.gate().isActive()) {
                throw abort(Failure.CANCELLED);
            }

            String tempName = chooseTempName(rootBefore);
            ChildEntry stageEntry;
            try {
                stageEntry = provider.createDocument(destination, tempName, TreeProvider.DIRECTORY_MIME);
            } catch (SecurityException e) {
                throw new Abort(Failure.NO_PERMISSION, e);
            } catch (IOException | RuntimeException e) {
                stageCreateUncertain = true;
                throw new Abort(Failure.RESIDUAL_UNCERTAIN, e);
            }
            if (stageEntry == null) {
                stageCreateUncertain = true;
                throw new Abort(Failure.RESIDUAL_UNCERTAIN, null);
            }
            if (!tempName.equals(stageEntry.displayName())
                    || !TreeProvider.DIRECTORY_MIME.equals(stageEntry.mimeType())
                    || rootBefore.stream().anyMatch(child -> child.documentId().equals(stageEntry.documentId()))) {
                stageCreateUncertain = true;
                throw abort(Failure.RESIDUAL_UNCERTAIN);
            }
            stage = new Stage(destination, stageEntry);

            ensureDirectory(provider, stage, "files");

            long byteCount = 0L;
            for (CandidateFile file : files) {
                if (!request.gate().isActive()) {
                    throw abort(Failure.CANCELLED);
                }
                String parentPath = RelativePaths.parent(file.relativePath());
                ChildEntry parent = ensureDirectory(provider, stage, parentPath);
                ChildEntry document = createFile(
                        provider,
                        stage,
                        parentPath,
                        parent,
                        RelativePaths.name(file.relativePath()),
                        file);
                copyAndHash(provider, request.candidate(), file, document, request.gate());
                byteCount += file.size();
            }

            if (!request.gate().isActive()) {
                throw abort(Failure.CANCELLED);
            }

            verifyDirectory(provider, stage, "", stage.rootEntry, request.gate());
            List<ChildEntry> rootBeforeRename = provider.listChildren(destination);
            if (containsFinalName(rootBeforeRename)) {
                throw abort(Failure.DESTINATION_HAS_SIGNAL_BACKUPS);
            }
            if (!request.gate().isActive()) {
                throw abort(Failure.CANCELLED);
            }

            String rootIdBeforeRename = stage.rootEntry.documentId();
            ChildEntry renamed;
            try {
                renameStarted = true;
                renamed = provider.renameDocument(rootIdBeforeRename, FINAL_NAME);
            } catch (SecurityException e) {
                throw new Abort(Failure.NO_PERMISSION, e);
            } catch (IOException | RuntimeException e) {
                throw new Abort(Failure.RESIDUAL_UNCERTAIN, e);
            }
            if (renamed == null) {
                throw new Abort(Failure.RESIDUAL_UNCERTAIN, null);
            }
            stage.replaceRoot(renamed);

            if (!FINAL_NAME.equals(renamed.displayName())) {
                throw abort(Failure.NAME_CHANGED);
            }

            verifyRoot(provider, destination, stage);
            verifyDirectory(provider, stage, "", stage.rootEntry, request.gate());
            return new TreePublishResult(renamed.documentId(), files.size(), byteCount);
        } catch (Abort aborted) {
            CleanupOutcome cleanup = renameStarted ? renamedResidual(stage) : cleanup(
                    provider,
                    stage,
                    stageCreateUncertain || aborted.failure == Failure.RESIDUAL_UNCERTAIN);
            throw new TreePublishException(
                    aborted.failure,
                    cleanup.status(),
                    cleanup.residualDocumentId(),
                    aborted.getCause());
        } catch (IOException | RuntimeException e) {
            CleanupOutcome cleanup = renameStarted ? renamedResidual(stage) : cleanup(provider, stage, stageCreateUncertain);
            Failure failure = e instanceof SecurityException
                    ? Failure.NO_PERMISSION
                    : Failure.PROVIDER_FAILURE;
            throw new TreePublishException(
                    failure,
                    cleanup.status(),
                    cleanup.residualDocumentId(),
                    e);
        } finally {
            if (provider != null) {
                try {
                    provider.close();
                } catch (RuntimeException ignored) {
                    // close() is contractually non-throwing; do not mask the publication result.
                }
            }
        }
    }

    private static List<CandidateFile> validateCandidate(TreeCandidate candidate) {
        Objects.requireNonNull(candidate, "candidate");
        List<CandidateFile> declared = candidate.files();
        if (declared == null || declared.isEmpty()) {
            throw new IllegalArgumentException("candidate");
        }

        List<CandidateFile> snapshot = new ArrayList<>(declared.size());
        Set<String> paths = new HashSet<>();
        for (CandidateFile file : declared) {
            CandidateFile value = Objects.requireNonNull(file, "file");
            if (!paths.add(value.relativePath())) {
                throw new IllegalArgumentException("duplicate path");
            }
            snapshot.add(value);
        }

        for (String path : paths) {
            for (String parent = RelativePaths.parent(path);
                    !parent.isEmpty();
                    parent = RelativePaths.parent(parent)) {
                if (paths.contains(parent)) {
                    throw new IllegalArgumentException("file/directory conflict");
                }
            }
        }

        snapshot.sort(Comparator
                .comparingInt((CandidateFile file) -> RelativePaths.depth(file.relativePath()))
                .thenComparing(CandidateFile::relativePath));
        return List.copyOf(snapshot);
    }

    private static boolean containsFinalName(List<ChildEntry> children) {
        for (ChildEntry child : children) {
            if (FINAL_NAME.equals(child.displayName())) {
                return true;
            }
        }
        return false;
    }

    private static String chooseTempName(List<ChildEntry> children) throws Abort {
        Set<String> names = new HashSet<>();
        for (ChildEntry child : children) {
            names.add(child.displayName());
        }
        for (int i = 0; i < 8; i++) {
            String candidate = STAGE_PREFIX + UUID.randomUUID();
            if (!FINAL_NAME.equals(candidate) && names.add(candidate)) {
                return candidate;
            }
        }
        throw abort(Failure.PROVIDER_FAILURE);
    }

    private static ChildEntry ensureDirectory(
            TreePublishProvider provider,
            Stage stage,
            String path) throws IOException, Abort {
        if (path.isEmpty()) {
            return stage.rootEntry;
        }
        ChildEntry existing = stage.dirs.get(path);
        if (existing != null) {
            return existing;
        }

        String parentPath = RelativePaths.parent(path);
        String name = RelativePaths.name(path);
        ChildEntry parent = ensureDirectory(provider, stage, parentPath);

        ChildEntry created;
        try {
            created = provider.createDocument(
                    new TreeRef(parent.documentId()),
                    name,
                    TreeProvider.DIRECTORY_MIME);
        } catch (SecurityException e) {
            throw new Abort(Failure.NO_PERMISSION, e);
        } catch (IOException | RuntimeException e) {
            throw new Abort(Failure.RESIDUAL_UNCERTAIN, e);
        }
        if (created == null) {
            throw new Abort(Failure.RESIDUAL_UNCERTAIN, null);
        }

        String actualPath = RelativePaths.child(parentPath, created.displayName());
        stage.addChild(parentPath, created);
        stage.dirs.put(actualPath, created);

        if (!name.equals(created.displayName())) {
            throw abort(Failure.NAME_CHANGED);
        }
        return created;
    }

    private static ChildEntry createFile(
            TreePublishProvider provider,
            Stage stage,
            String parentPath,
            ChildEntry parent,
            String name,
            CandidateFile file) throws IOException, Abort {
        ChildEntry created;
        try {
            created = provider.createDocument(
                    new TreeRef(parent.documentId()),
                    name,
                    TreeProvider.FILE_MIME);
        } catch (SecurityException e) {
            throw new Abort(Failure.NO_PERMISSION, e);
        } catch (IOException | RuntimeException e) {
            throw new Abort(Failure.RESIDUAL_UNCERTAIN, e);
        }
        if (created == null) {
            throw new Abort(Failure.RESIDUAL_UNCERTAIN, null);
        }

        String actualPath = RelativePaths.child(parentPath, created.displayName());
        stage.addChild(parentPath, created);
        stage.files.put(actualPath, created);
        stage.fileSpecs.put(actualPath, file);

        if (!name.equals(created.displayName())) {
            throw abort(Failure.NAME_CHANGED);
        }
        return created;
    }

    private static void copyAndHash(
            TreePublishProvider provider,
            TreeCandidate candidate,
            CandidateFile file,
            ChildEntry document, PublishRequest.AttemptGate gate) throws IOException, Abort {
        MessageDigest digest = sha256();
        long count = 0L;

        try (InputStream in = candidate.open(file.relativePath());
                OutputStream out = provider.openOutputStream(document)) {
            Objects.requireNonNull(in, "in");
            Objects.requireNonNull(out, "out");

            byte[] buffer = new byte[BUFFER_SIZE];
            int read;
            while ((read = in.read(buffer)) != -1) {
                if (!gate.isActive()) throw abort(Failure.CANCELLED);
                if (read == 0) {
                    continue;
                }
                if (count + read > file.size()) {
                    throw abort(Failure.SOURCE_MISMATCH);
                }
                out.write(buffer, 0, read);
                digest.update(buffer, 0, read);
                count += read;
            }
            out.flush();
        }

        if (count != file.size()) {
            throw abort(Failure.SOURCE_MISMATCH);
        }
        if (!hashMatches(digest, file.sha256Hex())) {
            throw abort(Failure.SOURCE_MISMATCH);
        }
    }

    private static void verifyRoot(
            TreePublishProvider provider,
            TreeRef destination,
            Stage stage) throws IOException, Abort {
        List<ChildEntry> children = provider.listChildren(destination);
        ChildEntry match = null;
        int count = 0;

        for (ChildEntry child : children) {
            if (child.documentId().equals(stage.rootEntry.documentId())
                    && !FINAL_NAME.equals(child.displayName())) {
                throw abort(Failure.VERIFICATION_FAILED);
            }
            if (FINAL_NAME.equals(child.displayName())) {
                count++;
                match = child;
            }
        }

        if (count != 1
                || match == null
                || !match.documentId().equals(stage.rootEntry.documentId())) {
            throw abort(Failure.VERIFICATION_FAILED);
        }
    }

    private static void verifyDirectory(
            TreePublishProvider provider,
            Stage stage,
            String dirPath,
            ChildEntry dirEntry, PublishRequest.AttemptGate gate) throws IOException, Abort {
        if (!gate.isActive()) throw abort(Failure.CANCELLED);
        List<ChildEntry> actual = provider.listChildren(new TreeRef(dirEntry.documentId()));
        Map<String, ChildEntry> expected = stage.children.getOrDefault(dirPath, Map.of());

        if (actual.size() != expected.size()) {
            throw abort(Failure.VERIFICATION_FAILED);
        }

        Map<String, ChildEntry> actualByName = new HashMap<>();
        for (ChildEntry child : actual) {
            if (actualByName.put(child.displayName(), child) != null) {
                throw abort(Failure.VERIFICATION_FAILED);
            }
        }

        for (Map.Entry<String, ChildEntry> entry : expected.entrySet()) {
            ChildEntry actualChild = actualByName.get(entry.getKey());
            ChildEntry expectedChild = entry.getValue();
            if (actualChild == null
                    || !actualChild.mimeType().equals(expectedChild.mimeType())) {
                throw abort(Failure.VERIFICATION_FAILED);
            }

            String path = RelativePaths.child(dirPath, entry.getKey());
            if (stage.dirs.containsKey(path)) {
                verifyDirectory(provider, stage, path, actualChild, gate);
            } else if (stage.files.containsKey(path)) {
                CandidateFile file = stage.fileSpecs.get(path);
                if (file == null) {
                    throw abort(Failure.VERIFICATION_FAILED);
                }
                verifyFile(provider, actualChild, file, gate);
            } else {
                throw abort(Failure.VERIFICATION_FAILED);
            }
        }
    }

    private static void verifyFile(
            TreePublishProvider provider,
            ChildEntry document,
            CandidateFile file, PublishRequest.AttemptGate gate) throws IOException, Abort {
        MessageDigest digest = sha256();
        long count = 0L;

        try (InputStream in = provider.openInputStream(document)) {
            Objects.requireNonNull(in, "in");

            byte[] buffer = new byte[BUFFER_SIZE];
            int read;
            while ((read = in.read(buffer)) != -1) {
                if (!gate.isActive()) throw abort(Failure.CANCELLED);
                if (read == 0) {
                    continue;
                }
                count += read;
                if (count > file.size()) {
                    throw abort(Failure.HASH_MISMATCH);
                }
                digest.update(buffer, 0, read);
            }
        }

        if (count != file.size()) {
            throw abort(Failure.SHORT_WRITE);
        }
        if (!hashMatches(digest, file.sha256Hex())) {
            throw abort(Failure.HASH_MISMATCH);
        }
    }

    private static CleanupOutcome renamedResidual(Stage stage) {
        return new CleanupOutcome(Cleanup.UNCERTAIN, stage == null ? null : stage.rootEntry.documentId());
    }

    private static CleanupOutcome cleanup(
            TreePublishProvider provider,
            Stage stage,
            boolean uncertain) {
        if (provider == null || stage == null) {
            return new CleanupOutcome(
                    uncertain ? Cleanup.UNCERTAIN : Cleanup.NOT_STARTED,
                    null);
        }

        Set<String> residuals = new LinkedHashSet<>();
        try {
            cleanupDirectory(provider, stage, "", stage.rootEntry, residuals);
        } catch (RuntimeException e) {
            residuals.add(stage.rootEntry.documentId());
        }

        if (!residuals.isEmpty()) {
            return new CleanupOutcome(
                    uncertain ? Cleanup.UNCERTAIN : Cleanup.RESIDUAL,
                    residuals.iterator().next());
        }
        return new CleanupOutcome(
                uncertain ? Cleanup.UNCERTAIN : Cleanup.CLEAN,
                null);
    }

    private static boolean cleanupDirectory(
            TreePublishProvider provider,
            Stage stage,
            String dirPath,
            ChildEntry dirEntry,
            Set<String> residuals) {
        List<ChildEntry> actual;
        try {
            actual = provider.listChildren(new TreeRef(dirEntry.documentId()));
        } catch (Exception e) {
            residuals.add(dirEntry.documentId());
            return false;
        }
        if (actual == null) {
            residuals.add(dirEntry.documentId());
            return false;
        }

        Map<String, ChildEntry> expected = stage.children.getOrDefault(dirPath, Map.of());
        boolean unknownChild = false;
        for (ChildEntry child : actual) {
            ChildEntry expectedChild = expected.get(child.displayName());
            if (expectedChild == null
                    || !expectedChild.documentId().equals(child.documentId())) {
                unknownChild = true;
            }
        }

        boolean allClean = true;

        for (Map.Entry<String, ChildEntry> entry : expected.entrySet()) {
            String path = RelativePaths.child(dirPath, entry.getKey());
            if (!stage.dirs.containsKey(path)) {
                continue;
            }
            if (!cleanupDirectory(provider, stage, path, entry.getValue(), residuals)) {
                allClean = false;
            }
        }

        for (Map.Entry<String, ChildEntry> entry : expected.entrySet()) {
            String path = RelativePaths.child(dirPath, entry.getKey());
            if (!stage.files.containsKey(path)) {
                continue;
            }
            try {
                if (!provider.deleteDocument(entry.getValue().documentId())) {
                    residuals.add(entry.getValue().documentId());
                    allClean = false;
                }
            } catch (Exception e) {
                residuals.add(entry.getValue().documentId());
                allClean = false;
            }
        }

        if (unknownChild || !allClean) {
            residuals.add(dirEntry.documentId());
            return false;
        }

        try {
            if (!provider.deleteDocument(dirEntry.documentId())) {
                residuals.add(dirEntry.documentId());
                return false;
            }
        } catch (Exception e) {
            residuals.add(dirEntry.documentId());
            return false;
        }
        return true;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static boolean hashMatches(MessageDigest digest, String expectedHex) {
        return expectedHex.equals(hex(digest.digest()));
    }

    private static String hex(byte[] bytes) {
        char[] output = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            output[i * 2] = HEX[value >>> 4];
            output[i * 2 + 1] = HEX[value & 0x0f];
        }
        return new String(output);
    }

    private static Abort abort(Failure failure) {
        return new Abort(failure, null);
    }

    private static final class Abort extends Exception {

        final Failure failure;

        Abort(Failure failure, Throwable cause) {
            super(cause);
            this.failure = Objects.requireNonNull(failure, "failure");
        }
    }

    private record CleanupOutcome(Cleanup status, String residualDocumentId) {
    }

    private static final class Stage {

        final TreeRef destination;
        ChildEntry rootEntry;
        final Map<String, Map<String, ChildEntry>> children = new HashMap<>();
        final Map<String, ChildEntry> dirs = new HashMap<>();
        final Map<String, ChildEntry> files = new HashMap<>();
        final Map<String, CandidateFile> fileSpecs = new HashMap<>();

        Stage(TreeRef destination, ChildEntry rootEntry) {
            this.destination = destination;
            this.rootEntry = rootEntry;
            dirs.put("", rootEntry);
        }

        void addChild(String parentPath, ChildEntry child) {
            Map<String, ChildEntry> siblings = children.computeIfAbsent(
                    parentPath,
                    ignored -> new LinkedHashMap<>());
            ChildEntry previous = siblings.putIfAbsent(child.displayName(), child);
            if (previous != null && !previous.documentId().equals(child.documentId())) {
                throw new IllegalStateException("provider returned duplicate child name");
            }
        }

        void replaceRoot(ChildEntry renamed) {
            this.rootEntry = renamed;
            this.dirs.put("", renamed);
        }
    }
}
