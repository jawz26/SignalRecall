package com.signalarchiver.publish;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;

/**
 * Pre-verified app-private SignalBackups candidate.
 *
 * <p>Paths use {@code /} separators, are relative to the candidate root, and never start with
 * {@code /}. The list is the complete candidate manifest.
 */
public interface TreeCandidate {

    List<CandidateFile> files();

    InputStream open(String relativePath) throws IOException;
}
