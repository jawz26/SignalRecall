package com.example.signalarchivereader.backup;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.UUID;

/** Resolves an owner's public identity exported with the authenticated legacy backup. */
final class LegacyPublicOwnerEvidence {
    private static final int MAX_IDENTITIES = 250_000;
    private final Map<String, String> identities = new HashMap<>();
    private final Map<String, HashSet<String>> differentKeys = new HashMap<>();
    private int rows;
    private String ownerKey;
    private boolean conflictingKey;
    private boolean unusableRows;

    record Match(UUID aci, boolean conflict) {}

    static String fingerprint(byte[] key) {
        if (key.length != 33 || key[0] != 5) return null;
        try {
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(key));
        } catch (NoSuchAlgorithmException unavailable) { throw new IllegalStateException(unavailable); }
    }

    void setPublicKey(String fingerprint) {
        if (fingerprint == null) return;
        if (ownerKey != null && !ownerKey.equals(fingerprint)) conflictingKey = true;
        ownerKey = fingerprint;
    }

    void add(String address, String encodedKey) {
        if (unusableRows || address == null || address.length() > 36 || encodedKey == null
                || encodedKey.length() > 64) return;
        byte[] bytes;
        try { bytes = Base64.getDecoder().decode(encodedKey); }
        catch (IllegalArgumentException invalid) { return; }
        try {
            String fingerprint = fingerprint(bytes);
            if (fingerprint == null) return;
            if (++rows > MAX_IDENTITIES) {
                ignoreRows();
                return;
            }
            String previous = identities.putIfAbsent(address, fingerprint);
            if (previous != null && !previous.equals(fingerprint)) {
                differentKeys.computeIfAbsent(address, unused -> new HashSet<>()).add(fingerprint);
            }
        } finally { Arrays.fill(bytes, (byte) 0); }
    }

    void ignoreRows() {
        unusableRows = true;
        identities.clear();
        differentKeys.clear();
    }

    Match find(Map<Long, UUID> acis, Map<Long, String> groupIds) {
        if (conflictingKey) return new Match(null, true);
        if (unusableRows || ownerKey == null || identities.isEmpty()) return new Match(null, false);
        var known = new HashSet<UUID>();
        acis.forEach((id, aci) -> {
            if (!groupIds.containsKey(id)) known.add(aci);
        });
        UUID owner = null;
        for (var entry : identities.entrySet()) {
            var conflicting = differentKeys.get(entry.getKey());
            boolean primaryMatch = ownerKey.equals(entry.getValue());
            if (!primaryMatch && (conflicting == null || !conflicting.contains(ownerKey))) continue;
            UUID candidate = recipient(entry.getKey(), acis, groupIds);
            if (candidate == null || !known.contains(candidate)) continue;
            if (conflicting != null) return new Match(null, true);
            if (owner != null && !owner.equals(candidate)) return new Match(null, true);
            owner = candidate;
        }
        return new Match(owner, false);
    }

    private static UUID recipient(String address, Map<Long, UUID> acis, Map<Long, String> groupIds) {
        if (address.matches("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) {
            return UUID.fromString(address);
        }
        try {
            long id = Long.parseLong(address);
            return id > 0 && !groupIds.containsKey(id) ? acis.get(id) : null;
        } catch (NumberFormatException unsupported) { return null; }
    }
}
