package org.signalarchiver.viewer;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.text.InputFilter;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.Spinner;
import android.widget.ArrayAdapter;
import android.widget.TextView;
import android.widget.Toast;

import org.signalarchiver.viewer.importer.ModernSnapshotLayout;
import org.signalarchiver.viewer.importer.readers.DocumentTreeEntries;
import org.signalarchiver.viewer.importer.readers.ModernImportFailure;
import org.signalarchiver.viewer.store.Vault;
import com.example.signalarchivereader.backup.BackupException;

import java.io.FilterInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** First local reader. All decoding, key derivation and database work is serialized off the UI thread. */
public final class MainActivity extends Activity {
    private static final int PICK = 17;
    private static final int PICK_TREE = 23;
    private static final int DEVICE_CREDENTIAL = 41;
    private static final long MINUTE = 60_000;
    private static final long[] APP_DELAYS = { SessionLockClock.DISABLED, 0, MINUTE, 5 * MINUTE, 15 * MINUTE };
    private static final long[] ARCHIVE_DELAYS = { 0, MINUTE, 5 * MINUTE, 15 * MINUTE, SessionLockClock.DISABLED };
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private volatile int generation;
    private Vault vault; // Only touched on IO.
    private Uri picked; // Legacy single-document selection, ephemeral.
    private Uri pickedTree; // Modern tree selection, read-only and ephemeral.
    private LinearLayout layout;
    private ArchiveTheme theme;
    private boolean unlocked;
    private ArchiveCatalog catalog;
    private ArchiveCatalog.Entry selectedArchive;
    private String draftName;
    private int nextPickerCode = 100;
    private int pickerCode;
    private int pickerKind;
    private String pickerArchive;
    private ArchiveBrowser browser;
    private SharedPreferences lockSettings;
    private LockCountdown countdown;
    private final SessionLockClock lockClock = new SessionLockClock();
    private final Handler lockHandler = new Handler(Looper.getMainLooper());
    private final Runnable deadlineCheck = this::checkLockDeadlines;
    private boolean appGateVisible;
    private boolean openingArchive;
    private boolean archiveManagementVisible;
    private boolean archiveDeletionInFlight;
    private boolean background;
    private boolean credentialPrompt;
    private final BroadcastReceiver lockReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (Intent.ACTION_SCREEN_OFF.equals(intent.getAction())) {
                if (lockSettings.getBoolean("lock_screen_off", false)) {
                    if (savedAppDelay() != SessionLockClock.DISABLED && deviceSecure()) lockAppManually();
                    else if (unlocked || openingArchive) lock(true);
                }
            } else if (countdown.action().equals(intent.getAction())) {
                long now = SystemClock.elapsedRealtime();
                if (checkLockDeadlines(now)) return;
                long app = lockClock.appDeadline();
                long archive = lockClock.archiveDeadline();
                long expected = intent.getLongExtra(LockCountdown.EXTRA_DEADLINE, SessionLockClock.NEVER);
                boolean appScope = intent.getBooleanExtra(LockCountdown.EXTRA_APP, false);
                if (!background || expected == SessionLockClock.NEVER || expected != Math.min(app, archive)
                        || appScope != (app <= archive)) return;
                if (appScope) lockAppManually();
                else if (unlocked) lock(true);
            }
        }
    };

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        theme = ArchiveTheme.from(this);
        lockSettings = getSharedPreferences("locking", MODE_PRIVATE);
        countdown = new LockCountdown(this);
        IntentFilter lockActions = new IntentFilter(Intent.ACTION_SCREEN_OFF);
        lockActions.addAction(countdown.action());
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(lockReceiver, lockActions, RECEIVER_NOT_EXPORTED);
        else registerReceiver(lockReceiver, lockActions, getPackageName() + ".LOCK_INTERNAL", null);
        catalog = new ArchiveCatalog(getNoBackupFilesDir());
        IO.execute(catalog::cleanPendingDeletions);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        browser = new ArchiveBrowser(this, IO, new ArchiveBrowser.Host() {
            @Override public void chooseLegacyBackup() { choose(); }
            @Override public void chooseModernBackup() { chooseModern(); }
            @Override public void lockArchive() { lock(true); }
            @Override public void showArchives() { returnToArchives(); }
            @Override public void lockSettings() { showLockSettings(); }
        });
        String path = state == null ? null : state.getString("selected_archive");
        if (path != null) {
            for (ArchiveCatalog.Entry entry : catalog.list()) {
                if (entry.folder().getAbsolutePath().equals(path)) {
                    selectedArchive = entry;
                    break;
                }
            }
        }
        if (selectedArchive != null) {
            nextPickerCode = state.getInt("next_picker_code", nextPickerCode);
            pickerCode = state.getInt("picker_code");
            pickerKind = state.getInt("picker_kind");
            pickerArchive = state.getString("picker_archive");
        }
        configureLockClock();
        if (deviceSecure() && (savedAppDelay() != SessionLockClock.DISABLED
                || lockSettings.getBoolean("manual_app_locked", false))) lockClock.lockApp();
        if (!checkLockDeadlines()) showProtectedScreen();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        if (selectedArchive != null) {
            state.putString("selected_archive", selectedArchive.folder().getAbsolutePath());
            state.putInt("next_picker_code", nextPickerCode);
            state.putInt("picker_code", pickerCode);
            state.putInt("picker_kind", pickerKind);
            state.putString("picker_archive", pickerArchive);
        }
    }

    private void showArchives() {
        if (archiveDeletionInFlight) {
            screen("Deleting archive");
            return;
        }
        archiveManagementVisible = false;
        screen("SignalRecall");
        label("Signal backup reader", 16);
        label("Archives", 20);
        List<ArchiveCatalog.Entry> archives = catalog.list();
        if (archives.isEmpty()) label("Import a Signal backup to browse your chats, media, and calls.", 16);
        primaryButton("Import backup", () -> startNewArchive(
                archives.isEmpty() ? "My archive" : "", null));
        if (!archives.isEmpty()) button("Manage archives", () -> showArchiveManagement(""));
        for (ArchiveCatalog.Entry entry : archives) {
            button(entry.name(), () -> {
                selectedArchive = entry;
                configureLockClock();
                gate("");
            });
        }
        button("Lock app", this::lockAppManually);
        button("Privacy & locking", this::showLockSettings);
    }

    private void showArchiveManagement(String notice) {
        archiveManagementVisible = true;
        screen("Manage archives");
        if (!notice.isEmpty()) label(notice, 16);
        var archives = catalog.list();
        if (!archives.isEmpty()) label("Choose an archive to manage.", 16);
        for (var entry : archives) button(entry.name(), () -> manageArchive(entry));
        button("Back to archives", this::showArchives);
    }

    private void manageArchive(ArchiveCatalog.Entry entry) {
        screen(entry.name());
        button("Rename archive", () -> renameArchive(entry));
        button("Delete archive", () -> confirmArchiveDeletion(entry));
        button("Cancel", () -> showArchiveManagement(""));
    }

    private void renameArchive(ArchiveCatalog.Entry entry) {
        screen("Rename archive");
        EditText name = new EditText(this);
        name.setHint("Archive name");
        name.setSingleLine(true);
        name.setFilters(new InputFilter[] { new InputFilter.LengthFilter(60) });
        name.setSaveEnabled(false);
        name.setText(entry.name());
        name.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        layout.addView(name);
        primaryButton("Save name", () -> {
            String value = name.getText().toString();
            int token = generation;
            screen("Renaming archive");
            IO.execute(() -> {
                try {
                    catalog.rename(entry, value);
                    post(token, () -> showArchiveManagement("Archive renamed."));
                } catch (IOException failure) {
                    post(token, () -> showArchiveManagement("Could not rename the archive. Enter a valid name."));
                }
            });
        });
        button("Cancel", () -> manageArchive(entry));
    }

    private void confirmArchiveDeletion(ArchiveCatalog.Entry entry) {
        screen("Delete archive?");
        label(entry.name(), 18);
        label("This permanently deletes this local archive. Keep the original backup and its recovery key so you can import it again.", 16);
        button("Delete archive", () -> deleteArchive(entry));
        primaryButton("Cancel", () -> manageArchive(entry));
    }
    private void deleteArchive(ArchiveCatalog.Entry entry) {
        if (archiveDeletionInFlight || appGateVisible || checkLockDeadlines()) return;
        resetSession(true);
        int token = generation;
        archiveDeletionInFlight = true;
        screen("Deleting archive");
        IO.execute(() -> {
            String notice;
            try {
                notice = catalog.delete(entry) == ArchiveCatalog.Deletion.DELETED
                        ? "Archive deleted."
                        : "Archive removed. Storage cleanup will retry the next time the app opens.";
            } catch (IOException | RuntimeException failure) {
                notice = "The archive could not be deleted.";
            }
            String outcome = notice;
            runOnUiThread(() -> {
                archiveDeletionInFlight = false;
                post(token, () -> showArchiveManagement(outcome));
            });
        });
    }

    private void startNewArchive(String name, Uri selectedBackup) {
        resetSession(true);
        pickerArchive = null;
        selectedArchive = null;
        configureLockClock();
        draftName = name;
        picked = selectedBackup;
        gate("");
    }

    private void returnToArchives() {
        resetSession(true);
        pickerArchive = null;
        selectedArchive = null;
        configureLockClock();
        draftName = null;
        showArchives();
    }

    private void screen(String title) {
        if (browser != null) browser.detach();
        ScrollView scroller = new ScrollView(this);
        scroller.setSaveEnabled(false);
        scroller.setFillViewport(true);
        scroller.setBackgroundColor(theme.background());
        layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = ArchiveTheme.dp(this, 20);
        layout.setPadding(pad, pad, pad, pad);
        scroller.setFitsSystemWindows(true);
        scroller.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        scroller.addView(layout);
        setContentView(scroller);
        label(title, 24);
    }

    private void label(String value, int size) {
        TextView t = new TextView(this);
        t.setText(value);
        boolean heading = size == 24;
        t.setTextSize(heading ? 30 : size);
        t.setTextColor(heading ? theme.text() : theme.muted());
        if (heading) {
            t.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            if (Build.VERSION.SDK_INT >= 28) t.setAccessibilityHeading(true);
        }
        t.setPadding(0, ArchiveTheme.dp(this, 6), 0, ArchiveTheme.dp(this, heading ? 16 : 8));
        layout.addView(t);
    }

    private void button(String text, Runnable action) {
        styledButton(text, action, false);
    }

    private void primaryButton(String text, Runnable action) {
        styledButton(text, action, true);
    }

    private void styledButton(String text, Runnable action, boolean prominent) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setGravity(android.view.Gravity.START | android.view.Gravity.CENTER_VERTICAL);
        b.setTextSize(15);
        b.setTextColor(prominent ? theme.onAccent() : theme.text());
        b.setMinHeight(ArchiveTheme.dp(this, 48));
        b.setPadding(ArchiveTheme.dp(this, 14), ArchiveTheme.dp(this, 9),
                ArchiveTheme.dp(this, 14), ArchiveTheme.dp(this, 9));
        b.setStateListAnimator(null);
        b.setBackground(theme.action(this, prominent ? theme.accent() : theme.surface(), 14, !prominent));
        b.setOnClickListener(v -> action.run());
        var row = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        row.topMargin = ArchiveTheme.dp(this, 8);
        layout.addView(b, row);
    }

    private EditText secret(String hint) {
        EditText e = new EditText(this);
        e.setSingleLine(true);
        e.setHint(hint);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING | EditorInfo.IME_ACTION_DONE);
        e.setSaveEnabled(false);
        e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        e.setTextColor(theme.text());
        e.setHintTextColor(theme.muted());
        e.setMinHeight(ArchiveTheme.dp(this, 52));
        e.setPadding(ArchiveTheme.dp(this, 12), ArchiveTheme.dp(this, 10),
                ArchiveTheme.dp(this, 12), ArchiveTheme.dp(this, 10));
        e.setBackground(theme.panel(this, theme.surface(), 12, true));
        layout.addView(e);
        return e;
    }

    private char[] take(EditText input) {
        int n = input.length();
        char[] result = new char[n];
        input.getText().getChars(0, n, result, 0);
        input.getText().clear();
        return result;
    }

    private void gate(String notice) {
        ArchiveCatalog.Entry target = selectedArchive;
        if (target == null && draftName == null) {
            showArchives();
            return;
        }
        boolean exists = target != null;
        screen(exists ? "Unlock archive" : "Create a local archive");
        if (target != null) label(target.name(), 16);
        EditText archiveName = target != null ? null : new EditText(this);
        if (archiveName != null) {
            archiveName.setSingleLine(true);
            archiveName.setHint("Archive name");
            archiveName.setFilters(new InputFilter[] { new InputFilter.LengthFilter(60) });
            archiveName.setText(draftName);
            archiveName.setSaveEnabled(false);
            archiveName.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
            layout.addView(archiveName);
        }
        label(exists ? "Enter your archive password." :
                "Choose a password for this encrypted archive.", 16);
        if (picked != null) label("A backup is selected. Unlock to continue.", 16);
        else if (pickedTree != null) label("A modern backup folder is selected. Unlock to continue.", 16);
        if (!notice.isEmpty()) label(notice,16);
        EditText password = secret("Archive password");
        EditText confirm = exists ? null : secret("Repeat archive password");
        button(exists ? "Unlock" : "Create archive", () -> {
            if (archiveName != null) {
                draftName = archiveName.getText().toString().trim();
                if (draftName.isEmpty()) {
                    archiveName.setError("Enter an archive name.");
                    return;
                }
            }
            String name = draftName;
            char[] chars = take(password);
            if (confirm != null) {
                char[] repeat = take(confirm);
                boolean valid = chars.length >= 10 && Arrays.equals(chars, repeat);
                Arrays.fill(repeat, '\0');
                if (!valid) {
                    Arrays.fill(chars, '\0');
                    gate("Use at least 10 characters and enter the same password twice.");
                    return;
                }
            }
            int token = generation;
            openingArchive = true;
            screen("Opening archive…");
            IO.execute(() -> {
                try {
                    ArchiveCatalog.Entry opened = exists ? target : catalog.reserve(name);
                    vault = exists ? Vault.open(opened.folder(), chars) : Vault.create(opened.folder(), chars);
                    post(token, () -> {
                        selectedArchive = opened;
                        draftName = null;
                        openingArchive = false;
                        unlocked = true;
                        configureLockClock();
                        lockClock.openArchive(SystemClock.elapsedRealtime());
                        if (background && savedArchiveDelay() == 0) { lock(true); return; }
                        scheduleDeadline();
                        showProtectedScreen();
                    });
                } catch (Exception e) {
                    post(token, () -> {
                        openingArchive = false;
                        gate("Could not open the archive. Check the password and available storage.");
                    });
                } finally { Arrays.fill(chars, '\0'); }
            });
        });
        button("Back to archives", this::returnToArchives);
    }

    private void post(int token, Runnable action) {
        runOnUiThread(() -> {
            if (!isFinishing() && !isDestroyed() && !checkLockDeadlines() && token == generation) action.run();
        });
    }

    private void library(int offset) {
        library(offset, "");
    }

    private void library(int offset, String notice) {
        browser.showChats(vault, offset, notice, selectedArchive.name());
    }

    private void choose() {
        chooseLegacyDocument(PICK);
    }

    private void chooseLegacyDocument(int kind) {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("*/*");
        picker.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        showPicker(picker, kind);
    }

    private void chooseModern() {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        picker.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        picker.putExtra(DocumentsContract.EXTRA_INITIAL_URI, DocumentsContract.buildDocumentUri(
                "com.android.externalstorage.documents", "primary:Documents"));
        showPicker(picker, PICK_TREE);
    }


    private void showPicker(Intent intent, int kind) {
        if (selectedArchive == null) return;
        pickerArchive = selectedArchive.folder().getAbsolutePath();
        pickerKind = kind;
        pickerCode = nextPickerCode;
        nextPickerCode = nextPickerCode == 65535 ? 100 : nextPickerCode + 1;
        startActivityForResult(intent, pickerCode);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == DEVICE_CREDENTIAL) {
            credentialPrompt = false;
            if (result == RESULT_OK) {
                lockSettings.edit().remove("manual_app_locked").apply();
                lockClock.authenticateApp();
                lockClock.foreground(SystemClock.elapsedRealtime());
                appGateVisible = false;
                if (!checkLockDeadlines()) showProtectedScreen();
            }
            return;
        }
        checkLockDeadlines();
        if (request != pickerCode || selectedArchive == null
                || !selectedArchive.folder().getAbsolutePath().equals(pickerArchive)) return;
        request = pickerKind;
        pickerArchive = null;
        if (request == PICK) {
            if (result != RESULT_OK || data == null || data.getData() == null) return;
            Uri uri = data.getData();
            if (!"content".equals(uri.getScheme())) return;
            picked = uri;
            pickedTree = null;
            if (!appGateVisible) showProtectedScreen();
            return;
        }
        if (request == PICK_TREE) {
            if (result != RESULT_OK || data == null || data.getData() == null) return;
            Uri uri = data.getData();
            if (!"content".equals(uri.getScheme())) return;
            pickedTree = uri;
            picked = null;
            if (!appGateVisible) showProtectedScreen();
        }
    }

    private void discoverModern() {
        Uri tree = pickedTree;
        if (tree == null) { library(0); return; }
        int token = generation;
        screen("Reading modern backup…");
        IO.execute(() -> {
            final List<ModernSnapshotLayout.Snapshot> found;
            try {
                DocumentTreeEntries entries = DocumentTreeEntries.selected(getContentResolver(), tree);
                found = ModernSnapshotLayout.discover(entries);
            } catch (Exception e) {
                post(token, () -> {
                    pickedTree = null;
                    screen("Could not read the modern backup folder");
                    label("The folder could not be opened as a Signal on-device backup, or was unreadable.", 16);
                    button("Back to chats", () -> library(0));
                    button("Lock archive", () -> lock(true));
                });
                return;
            }
            post(token, () -> {
                if (found == null || found.isEmpty()) {
                    pickedTree = null;
                    screen("No modern backup found");
                    label("This folder has no complete Signal on-device backup snapshot.", 16);
                    button("Back to chats", () -> library(0));
                    button("Lock archive", () -> lock(true));
                } else {
                    modernChooser(found);
                }
            });
        });
    }

    private void modernChooser(List<ModernSnapshotLayout.Snapshot> found) {
        screen("Modern backup snapshots");
        label("Choose the snapshot to import from this folder.", 16);
        for (int i = 0; i < found.size(); i++) {
            final ModernSnapshotLayout.Snapshot choice = found.get(i);
            String name = choice.name();
            button(name == null || name.isEmpty() ? "Signal backup" : name, () -> modernImport(choice));
        }
        button("Cancel", () -> { pickedTree = null; library(0); });
        button("Lock archive", () -> lock(true));
    }

    private void modernImport(ModernSnapshotLayout.Snapshot snapshot) {
        if (snapshot == null) { library(0); return; }
        screen("Import modern backup");
        label("Enter the 64-character recovery key as Signal displays it.", 16);
        label("Keep the complete backup folder and its recovery key somewhere safe.", 15);
        EditText password = secret("Signal recovery key");
        button("Import", () -> {
            char[] raw = new char[password.length()];
            password.getText().getChars(0, raw.length, raw, 0);
            char[] key;
            try {
                key = ModernImportFailure.normalizeKey(raw);
            } catch (ModernImportFailure e) {
                var failure = ModernImportFailure.of(e);
                password.setError(failure.explanation + " (" + failure.code + ")");
                return;
            } finally {
                Arrays.fill(raw, '\0');
            }
            password.getText().clear();
            int token = beginImport("Importing modern backup");
            IO.execute(() -> {
                Path spoolDir = null;
                Vault.ModernImportResult imported;
                try {
                    requireEmptyArchive();
                    spoolDir = Files.createTempDirectory(getCacheDir().toPath(), "modern-");
                    imported = vault.importModern(snapshot, key, spoolDir, () -> generation != token);
                } catch (Exception e) {
                    var failure = ModernImportFailure.of(e);
                    post(token, () -> {
                        countdown.importResult(false, showImportNotifications());
                        screen("Import did not finish");
                        label(failure.explanation + " (" + failure.code + ")", 16);
                        button("Try this snapshot again", () -> modernImport(snapshot));
                        button("Back to chats", () -> { pickedTree = null; library(0); });
                    });
                    return;
                } finally {
                    Arrays.fill(key, '\0');
                    deleteIfEmpty(spoolDir);
                }
                post(token, () -> {
                    pickedTree = null;
                    String notice = imported.added() ? "" : "This snapshot is already in the archive.";
                    if (imported.omittedMessages() > 0) {
                        notice = imported.omittedMessages() + " unsupported message records skipped.";
                    }
                    finishImport(notice, true);
                });
            });
        });
        button("Cancel", () -> { pickedTree = null; library(0); });
    }

    /** Deletes only our own empty spool parent; unknown contents are left untouched. */
    private static void deleteIfEmpty(Path dir) {
        if (dir == null) return;
        try {
            try (DirectoryStream<Path> children = Files.newDirectoryStream(dir)) {
                if (children.iterator().hasNext()) return;
            }
            Files.deleteIfExists(dir);
        } catch (IOException ignored) {
            // Best-effort cleanup of our own empty temp directory.
        }
    }

    private void importForm() {
        screen("Import legacy backup");
        label("Enter this backup’s 30-digit Signal passphrase.", 16);
        label("Keep your original backup file and passphrase somewhere safe.", 15);
        EditText password = secret("Backup passphrase");
        primaryButton("Import", () -> {
            Uri source = picked;
            char[] key = take(password);
            picked = null;
            int token = beginImport("Importing legacy backup");
            IO.execute(() -> {
                try {
                    requireEmptyArchive();
                    LegacyImportResult result = importLegacySelection(source, key, token);
                    post(token, () -> finishImport(result.notice(), true));
                } catch (Exception e) {
                    post(token, () -> {
                        countdown.importResult(false, showImportNotifications());
                        screen("Import did not finish");
                        LegacyImportStatus.Kind status = LegacyImportStatus.from(e);
                        label(status.explanation, 16);
                        label("Status code " + status.code, 14);
                        button("Back to archive", () -> library(0));
                    });
                } finally { Arrays.fill(key, '\0'); }
            });
        });
        button("Import Signal XML", this::importPlaintextSignalXml);
        button("Cancel", () -> { picked = null; library(0); });
    }

    private void importPlaintextSignalXml() {
        Uri source = picked;
        picked = null;
        int token = beginImport("Importing Signal XML");
        IO.execute(() -> {
            try (InputStream input = openLegacySelection(source, token)) {
                requireEmptyArchive();
                vault.importSignalXml(input, () -> generation != token);
                post(token, () -> finishImport("", false));
            } catch (Exception failure) {
                post(token, () -> {
                    countdown.importResult(false, showImportNotifications());
                    screen("XML import did not finish");
                    label("Select a complete plaintext Signal SMS file up to 16 MiB.", 16);
                    button("Back to archive", () -> library(0));
                });
            }
        });
    }

    private void requireEmptyArchive() throws IOException {
        if (vault == null || vault.hasImport()) throw new IOException("Use a new archive to import a backup.");
    }

    private int beginImport(String title) {
        screen(title);
        label("Checking the backup and saving records into your encrypted archive.", 16);
        var progress = new android.widget.ProgressBar(this);
        progress.setIndeterminate(true);
        layout.addView(progress);
        button("Cancel and lock archive", () -> lock(true));
        if (showImportNotifications()) countdown.importStarted();
        return generation;
    }

    private boolean showImportNotifications() {
        return lockSettings.getBoolean("notify_import", false);
    }

    private void finishImport(String notice, boolean hasRecoveryKey) {
        countdown.importResult(true, showImportNotifications());
        screen("Backup ready");
        if (!notice.isEmpty()) label(notice, 16);
        label(hasRecoveryKey ? "Keep your original backup and its Signal recovery key or passphrase somewhere safe."
                : "Keep your original XML file somewhere safe.", 16);
        primaryButton("Open archive", () -> library(0, notice));
    }
    private record LegacyImportResult(boolean added, boolean textOnly) {
        String notice() {
            if (textOnly) {
                return added ? "Text-only import. This backup’s chat names, senders, and attachments were not saved."
                        : "This backup is already saved as a text-only import.";
            }
            return added ? "" : "This backup is already in the archive.";
        }
    }

    private LegacyImportResult importLegacySelection(Uri source, char[] key, int token)
            throws IOException, java.security.GeneralSecurityException {
        String passphrase = new String(key);
        try (InputStream in = openLegacySelection(source, token)) {
            return new LegacyImportResult(vault.importPickedLegacy(
                    in, passphrase, () -> generation != token,
                    () -> openLegacySelection(source, token)), false);
        } catch (Vault.GuardedLegacyTrialException guarded) {
            Throwable cause = guarded.getCause();
            if (cause instanceof
                    com.example.signalarchivereader.backup.LegacyAuthenticatedProjection.StreamRequired e) {
                throw e;
            }
            if (cause instanceof BackupException.UnsupportedProfile e) throw e;
            if (cause instanceof IOException e) throw e;
            throw guarded;
        } catch (com.example.signalarchivereader.backup.LegacyAuthenticatedProjection.StreamRequired
                 | BackupException.UnsupportedProfile widerLayout) {
            try (InputStream in = openLegacySelection(source, token)) {
                return new LegacyImportResult(
                        vault.importStreamedLegacy(in, passphrase, () -> generation != token), false);
            } catch (BackupException.UnsupportedProfile unknownLayout) {
                try (InputStream in = openLegacySelection(source, token)) {
                    return new LegacyImportResult(
                            vault.importLegacyBackup(in, passphrase, () -> generation != token), true);
                }
            }
        }
    }

    private InputStream openLegacySelection(Uri source, int token) throws IOException {
        if (source == null || generation != token) throw new IOException("Backup selection expired");
        InputStream raw = getContentResolver().openInputStream(source);
        if (raw == null) throw new IOException("Backup document unavailable");
        return new FilterInputStream(raw) {
            private boolean closed;
            @Override public void close() throws IOException {
                if (closed) return;
                closed = true;
                super.close();
            }
            private void check() throws IOException {
                if (generation != token) throw new IOException("Import cancelled");
            }
            @Override public int read(byte[] b, int off, int len) throws IOException {
                check();
                return super.read(b, off, len);
            }
            @Override public int read() throws IOException {
                check();
                return super.read();
            }
        };
    }

    private void lock(boolean clearSource) {
        resetSession(clearSource);
        if (!appGateVisible) gate("");
        scheduleDeadline();
    }

    private void resetSession(boolean clearSource) {
        countdown.clearImport();
        if (browser != null) browser.detach();
        generation++;
        unlocked = false;
        openingArchive = false;
        lockClock.closeArchive();
        if (clearSource) {
            picked = null;
            pickedTree = null;
        }
        IO.execute(() -> { if (vault != null) { vault.close(); vault = null; } });
    }

    @Override protected void onResume() {
        super.onResume();
        long resumedAt = SystemClock.elapsedRealtime();
        checkLockDeadlines(resumedAt);
        background = false;
        lockClock.foreground(resumedAt);
        scheduleDeadline();
        if (!appGateVisible && browser != null) browser.resumeMedia();
    }

    @Override protected void onPause() {
        if (browser != null) browser.pauseMedia();
        super.onPause();
    }

    @Override protected void onStop() {
        super.onStop();
        background = true;
        lockClock.background(SystemClock.elapsedRealtime());
        if (!unlocked && (selectedArchive != null || draftName != null) && savedArchiveDelay() == 0) {
            lock(true);
        }
        checkLockDeadlines();
    }

    @Override protected void onDestroy() {
        lockHandler.removeCallbacks(deadlineCheck);
        countdown.clear();
        unregisterReceiver(lockReceiver);
        resetSession(true);
        super.onDestroy();
    }

    @Override public void onUserInteraction() {
        super.onUserInteraction();
        if (checkLockDeadlines()) return;
        lockClock.interact(SystemClock.elapsedRealtime());
        scheduleDeadline();
    }

    private long savedAppDelay() {
        return APP_DELAYS[lockSettings.getInt("app_delay", 0)];
    }

    private String archiveDelayKey() {
        return selectedArchive == null ? "archive_delay_default" :
                "archive_delay_" + selectedArchive.folder().getName();
    }

    private long savedArchiveDelay() {
        return ARCHIVE_DELAYS[lockSettings.getInt(archiveDelayKey(),
                lockSettings.getInt("archive_delay_default", 4))];
    }

    private void configureLockClock() {
        lockClock.configure(savedAppDelay(), savedArchiveDelay());
    }

    private void showLockSettings() {
        screen("Privacy & locking");
        label("App lock after leaving the app", 17);
        label("Unlock the app with your Android screen lock.", 15);
        Spinner app = choices(new String[] { "Off", "Immediately", "1 minute", "5 minutes", "15 minutes" },
                lockSettings.getInt("app_delay", 0));
        label(selectedArchive == null ? "Default archive lock" : "Auto-lock this archive", 17);
        Spinner archive = choices(new String[] { "When leaving the app", "After 1 minute idle",
                        "After 5 minutes idle", "After 15 minutes idle", "Off" },
                lockSettings.getInt(archiveDelayKey(), lockSettings.getInt("archive_delay_default", 4)));
        Switch screenOff = toggle("Lock when the screen turns off", lockSettings.getBoolean("lock_screen_off", false));
        Switch notify = toggle("Show the lock countdown in notifications", lockSettings.getBoolean("notify", false));
        Switch importNotify = toggle("Show import progress and completion", showImportNotifications());
        primaryButton("Save", () -> {
            var manager = getSystemService(KeyguardManager.class);
            int appChoice = app.getSelectedItemPosition();
            if (appChoice != 0 && !manager.isDeviceSecure()) {
                label("Set an Android screen lock to enable app reauthentication.", 15);
                return;
            }
            lockSettings.edit().putInt("app_delay", appChoice)
                    .putInt(archiveDelayKey(), archive.getSelectedItemPosition())
                    .putBoolean("lock_screen_off", screenOff.isChecked())
                    .putBoolean("notify", notify.isChecked())
                    .putBoolean("notify_import", importNotify.isChecked()).apply();
            configureLockClock();
            if (!checkLockDeadlines()) showProtectedScreen();
            if ((notify.isChecked() || importNotify.isChecked()) && Build.VERSION.SDK_INT >= 33 &&
                    checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                            != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[] { android.Manifest.permission.POST_NOTIFICATIONS }, 42);
            }
        });
        button("Lock app", this::lockAppManually);
        if (unlocked) button("Lock this archive", () -> lock(true));
        button("Cancel", this::showProtectedScreen);
    }

    private Spinner choices(String[] values, int selected) {
        Spinner picker = new Spinner(this);
        var adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, values);
        picker.setAdapter(adapter);
        picker.setSelection(selected);
        layout.addView(picker);
        return picker;
    }

    private Switch toggle(String title, boolean enabled) {
        Switch option = new Switch(this);
        option.setText(title);
        option.setChecked(enabled);
        layout.addView(option);
        return option;
    }

    private void showProtectedScreen() {
        if (appGateVisible) return;
        if (!unlocked) gate("");
        else if (picked != null) importForm();
        else if (pickedTree != null) discoverModern();
        else library(0);
    }
    private void showAppGate() {
        if (appGateVisible) return;
        appGateVisible = true;
        resetSession(false);
        screen("App locked");
        label("Use your Android screen lock to continue.", 16);
        button("Unlock app", () -> {
            if (credentialPrompt) return;
            var manager = getSystemService(KeyguardManager.class);
            Intent confirm = manager.createConfirmDeviceCredentialIntent("Unlock SignalRecall", null);
            if (confirm == null) {
                label("Set an Android screen lock, then try again.", 16);
                return;
            }
            credentialPrompt = true;
            startActivityForResult(confirm, DEVICE_CREDENTIAL);
        });
    }

    private boolean deviceSecure() {
        return getSystemService(KeyguardManager.class).isDeviceSecure();
    }

    private void lockAppManually() {
        if (!deviceSecure()) {
            Toast.makeText(this, "Set an Android screen lock to use app lock.", Toast.LENGTH_LONG).show();
            return;
        }
        lockSettings.edit().putBoolean("manual_app_locked", true).apply();
        lockClock.lockApp();
        resetSession(true);
        checkLockDeadlines();
    }
    private boolean checkLockDeadlines() {
        return checkLockDeadlines(SystemClock.elapsedRealtime());
    }

    private boolean checkLockDeadlines(long now) {
        if (deviceSecure() && lockClock.appExpired(now)) showAppGate();
        if (unlocked && lockClock.archiveExpired(now)) lock(true);
        scheduleDeadline();
        return appGateVisible;
    }

    private void scheduleDeadline() {
        lockHandler.removeCallbacks(deadlineCheck);
        long app = lockClock.appDeadline();
        long archive = lockClock.archiveDeadline();
        long next = Math.min(app, archive);
        long remaining = next == SessionLockClock.NEVER ? 0 : next - SystemClock.elapsedRealtime();
        if (next != SessionLockClock.NEVER) lockHandler.postDelayed(deadlineCheck, Math.max(1, remaining));
        if (background && remaining > 0 && lockSettings.getBoolean("notify", false)) {
            countdown.show(next, remaining, app <= archive);
        } else {
            countdown.clear();
        }
    }

    @Override public void onBackPressed() {
        if (appGateVisible) { super.onBackPressed(); return; }
        if (archiveDeletionInFlight) return;
        if (archiveManagementVisible) { showArchives(); return; }
        if (unlocked && browser != null && browser.handleBack()) {
            return;
        }
        if (unlocked || selectedArchive != null || draftName != null) returnToArchives();
        else super.onBackPressed();
    }
}
