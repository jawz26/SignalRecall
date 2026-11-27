package org.signalarchiver.viewer;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;

/** Private notifications for optional lock deadlines and backup imports. */
final class LockCountdown {
    static final String EXTRA_DEADLINE = "deadline";
    static final String EXTRA_APP = "app";
    private static final int LOCK_ID = 901;
    private static final int IMPORT_ID = 902;
    private static final String LOCK_CHANNEL = "lock_countdown";
    private static final String IMPORT_CHANNEL = "backup_import";
    private final Context context;
    private final NotificationManager notifications;

    LockCountdown(Context context) {
        this.context = context;
        notifications = context.getSystemService(NotificationManager.class);
    }

    String action() { return context.getPackageName() + ".LOCK_NOW"; }

    void show(long deadline, long remaining, boolean app) {
        if (!enabled()) return;
        notifications.createNotificationChannel(new NotificationChannel(
                LOCK_CHANNEL, "Lock countdown", NotificationManager.IMPORTANCE_LOW));
        PendingIntent lock = PendingIntent.getBroadcast(context, LOCK_ID, new Intent(action())
                .setPackage(context.getPackageName())
                .putExtra(EXTRA_DEADLINE, deadline).putExtra(EXTRA_APP, app),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification notification = new Notification.Builder(context, LOCK_CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle(app ? "App locks soon" : "Archive locks soon")
                .setWhen(System.currentTimeMillis() + remaining)
                .setUsesChronometer(true)
                .setChronometerCountDown(true)
                .setShowWhen(true)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setLocalOnly(true)
                .setOnlyAlertOnce(true)
                .setOngoing(true)
                .setTimeoutAfter(remaining)
                .addAction(new Notification.Action.Builder(null, "Lock now", lock).build())
                .build();
        notifications.notify(LOCK_ID, notification);
    }

    void importStarted() {
        if (!enabled()) return;
        notifications.notify(IMPORT_ID, importNotification("Importing backup")
                .setProgress(0, 0, true).setOngoing(true).build());
    }

    void importResult(boolean successful, boolean show) {
        clearImport();
        if (!show || !enabled()) return;
        notifications.notify(IMPORT_ID, importNotification(successful ? "Backup ready" : "Import did not finish")
                .setTimeoutAfter(60_000).build());
    }

    private Notification.Builder importNotification(String title) {
        notifications.createNotificationChannel(new NotificationChannel(
                IMPORT_CHANNEL, "Backup import", NotificationManager.IMPORTANCE_LOW));
        return new Notification.Builder(context, IMPORT_CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentTitle(title)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setLocalOnly(true)
                .setOnlyAlertOnce(true);
    }

    private boolean enabled() {
        return (Build.VERSION.SDK_INT < 33 || context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED) && notifications.areNotificationsEnabled();
    }

    void clear() { notifications.cancel(LOCK_ID); }
    void clearImport() { notifications.cancel(IMPORT_ID); }
}
