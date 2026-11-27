package org.signalarchiver.viewer;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.text.Editable;
import android.text.InputFilter;
import android.text.TextWatcher;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import org.signalarchiver.viewer.store.Vault;

import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/** Search retains only the visible page of hits in the unlocked archive. */
final class ChatSearchDialog {
    private final Activity activity;
    private final ExecutorService io;
    private final Vault vault;
    private final String chat;
    private final String chatTitle;
    private final Consumer<Match> open;
    private final ArrayList<Match> matches = new ArrayList<>();
    private final AlertDialog dialog;
    private final EditText query;
    private final TextView status;
    private final Button earlier;
    private final ListView results;
    private final ArrayAdapter<String> adapter;
    private volatile int request;
    private record Cursor(int chatIndex, int offset, Vault.Chat conversation) {}
    record Match(String chat, String title, ChatMessageSearch.Hit hit) {}
    private Cursor next;
    private Pattern submitted;

    ChatSearchDialog(Activity activity, ExecutorService io, Vault vault, String chat, String chatTitle,
                     Consumer<Match> open) {
        this.activity = activity;
        this.io = io;
        this.vault = vault;
        this.chat = chat;
        this.chatTitle = chatTitle;
        this.open = open;
        LinearLayout panel = new LinearLayout(activity);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(20), 0, dp(20), dp(8));

        query = new EditText(activity);
        query.setHint("Search messages");
        query.setSingleLine(true);
        query.setFilters(new InputFilter[]{new InputFilter.LengthFilter(256)});
        query.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        query.setSaveEnabled(false);
        query.setImeOptions(EditorInfo.IME_ACTION_SEARCH | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        query.setOnEditorActionListener((view, action, event) -> {
            if (action != EditorInfo.IME_ACTION_SEARCH) return false;
            start();
            return true;
        });
        panel.addView(query);

        Button search = new Button(activity);
        search.setText("Search");
        search.setAllCaps(false);
        search.setOnClickListener(view -> start());
        panel.addView(search);

        status = new TextView(activity);
        status.setText(chat == null ? "Enter words from any chat in this archive." : "Enter words from this chat.");
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        panel.addView(status);
        results = new ListView(activity);
        results.setSaveEnabled(false);
        adapter = new ArrayAdapter<>(activity, android.R.layout.simple_list_item_1);
        results.setAdapter(adapter);
        results.setOnItemClickListener((parent, view, position, id) -> {
            if (position >= matches.size()) return;
            Match match = matches.get(position);
            dismiss();
            open.accept(match);
        });
        panel.addView(results, new LinearLayout.LayoutParams(-1, dp(230)));

        earlier = new Button(activity);
        earlier.setText("More matches");
        earlier.setAllCaps(false);
        earlier.setVisibility(View.GONE);
        earlier.setOnClickListener(view -> load(next));
        panel.addView(earlier);

        query.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence text, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence text, int start, int before, int count) {
                reset();
                status.setText(chat == null ? "Enter words from any chat in this archive." : "Enter words from this chat.");
            }
            @Override public void afterTextChanged(Editable text) {}
        });
        dialog = new AlertDialog.Builder(activity).setTitle(chat == null ? "Search archive" : "Search in chat").setView(panel)
                .setNegativeButton("Close", null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.setOnDismissListener(ignored -> {
            reset();
            query.getText().clear();
        });
    }

    void show() { dialog.show(); }

    void dismiss() {
        reset();
        dialog.dismiss();
    }

    private void reset() {
        request++;
        submitted = null;
        next = null;
        matches.clear();
        earlier.setVisibility(View.GONE);
        adapter.clear();
    }

    private void start() {
        Pattern term = ChatMessageSearch.term(query.getText().toString());
        if (term == null) return;
        submitted = term;
        var keyboard = (InputMethodManager) activity.getSystemService(Context.INPUT_METHOD_SERVICE);
        if (keyboard != null) keyboard.hideSoftInputFromWindow(query.getWindowToken(), 0);
        load(new Cursor(0, 0, null));
    }

    private void load(Cursor from) {
        Pattern term = submitted;
        if (term == null || from == null) return;
        int token = ++request;
        earlier.setVisibility(View.GONE);
        matches.clear();
        adapter.clear();
        status.setText("Searching…");
        scan(token, term, from, new ArrayList<>());
    }

    private void scan(int token, Pattern term, Cursor cursor, ArrayList<Match> hits) {
        io.execute(() -> {
            if (token != request) return;
            try {
                Vault.Chat conversation = cursor.conversation();
                if (chat == null && conversation == null) {
                    var page = vault.recentChats(cursor.chatIndex(), 1);
                    if (page.isEmpty()) {
                        activity.runOnUiThread(() -> showMatches(token, null, hits));
                        return;
                    }
                    conversation = page.get(0);
                }
                String id = chat == null ? conversation.id : chat;
                String title = chat == null ? conversation.title : chatTitle;
                var slice = ChatMessageSearch.read(vault, id, term, cursor.offset(),
                        ChatMessageSearch.RESULTS_PER_PAGE - hits.size(), () -> token != request);
                if (token != request) return;
                for (var hit : slice.hits()) hits.add(new Match(id, title, hit));
                Cursor continuation = slice.exhausted()
                        ? (chat == null ? new Cursor(cursor.chatIndex() + 1, 0, null) : null)
                        : new Cursor(cursor.chatIndex(), slice.nextOffset(), conversation);
                if (continuation != null && hits.size() < ChatMessageSearch.RESULTS_PER_PAGE) {
                    // Yield between slices so archive locking can cancel the scan.
                    scan(token, term, continuation, hits);
                } else {
                    activity.runOnUiThread(() -> showMatches(token, continuation, hits));
                }
            } catch (Exception failure) {
                activity.runOnUiThread(() -> {
                    if (token == request && dialog.isShowing()) status.setText("Could not search the archive.");
                });
            }
        });
    }

    private void showMatches(int token, Cursor continuation, ArrayList<Match> hits) {
        if (token != request || !dialog.isShowing()) return;
        matches.addAll(hits);
        DateFormat time = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT);
        for (var match : hits) {
            var hit = match.hit();
            String when = hit.time() > 0 ? time.format(new Date(hit.time())) : "Time unavailable";
            String title = chat == null && match.title() != null ? match.title() + "\n" : "";
            adapter.add(title + hit.sender() + " · " + when + "\n" + hit.excerpt());
        }
        results.setSelection(0);
        status.setText(hits.isEmpty() ? "No matching messages." : "Tap a match to open it.");
        next = continuation;
        earlier.setVisibility(continuation == null ? View.GONE : View.VISIBLE);
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
