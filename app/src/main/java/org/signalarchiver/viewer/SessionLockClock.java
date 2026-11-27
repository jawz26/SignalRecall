package org.signalarchiver.viewer;

/** Tracks independent app-background and archive-idle deadlines in elapsed realtime. */
final class SessionLockClock {
    static final long NEVER = Long.MAX_VALUE;
    static final long DISABLED = -1;
    private long appDelay = DISABLED;
    private long archiveDelay = DISABLED;
    private long backgroundSince = NEVER;
    private long lastArchiveActivity = NEVER;
    private boolean appLocked;

    void configure(long appDelay, long archiveDelay) {
        this.appDelay = appDelay;
        this.archiveDelay = archiveDelay;
    }

    void background(long now) {
        if (backgroundSince == NEVER) backgroundSince = now;
    }

    void foreground(long now) {
        appExpired(now);
        backgroundSince = NEVER;
    }

    long appDeadline() {
        return backgroundSince == NEVER || appDelay == DISABLED || appLocked ?
                NEVER : backgroundSince + appDelay;
    }

    long archiveDeadline() {
        if (lastArchiveActivity == NEVER || archiveDelay == DISABLED) return NEVER;
        if (archiveDelay == 0) return backgroundSince;
        return lastArchiveActivity + archiveDelay;
    }

    boolean appExpired(long now) {
        if (now >= appDeadline()) appLocked = true;
        return appLocked;
    }

    boolean archiveExpired(long now) {
        return now >= archiveDeadline();
    }

    void lockApp() { appLocked = true; }
    void authenticateApp() { appLocked = false; }
    void openArchive(long now) { lastArchiveActivity = now; }
    void closeArchive() { lastArchiveActivity = NEVER; }

    void interact(long now) {
        if (lastArchiveActivity != NEVER && backgroundSince == NEVER && !appExpired(now) && !archiveExpired(now)) {
            lastArchiveActivity = now;
        }
    }
}
