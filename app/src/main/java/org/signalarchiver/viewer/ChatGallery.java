package org.signalarchiver.viewer;

import android.app.Activity;
import android.app.Dialog;
import android.content.res.ColorStateList;
import android.graphics.drawable.ColorDrawable;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.AbsListView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.GridView;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.signalarchiver.viewer.store.Vault;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.function.Consumer;

/** A paged attachment gallery that owns only metadata and visible thumbnail jobs. */
final class ChatGallery {
    private final Activity activity;
    private final Executor io;
    private final InlineMedia thumbnails;
    private final int background, surface, foreground, accent;
    private Gallery active;

    ChatGallery(Activity activity, Executor io, int background, int surface, int foreground, int accent) {
        this.activity = activity;
        this.io = io;
        this.background = background;
        this.surface = surface;
        this.foreground = foreground;
        this.accent = accent;
        thumbnails = new InlineMedia(activity, io, dp(180));
    }

    void show(Vault vault, String chat, String title, Consumer<ChatMediaPage.Item> open) {
        close();
        Gallery gallery = new Gallery(vault, chat, open);
        active = gallery;
        Dialog dialog = gallery.dialog;
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(12), dp(12), dp(12), dp(12));
        root.setBackgroundColor(background);

        LinearLayout bar = new LinearLayout(activity);
        Button back = button("Back");
        back.setOnClickListener(v -> close());
        bar.addView(back);
        TextView heading = text("All media · " + title, 20);
        heading.setMaxLines(2);
        bar.addView(heading, new LinearLayout.LayoutParams(0, -2, 1));
        root.addView(bar);

        LinearLayout tabs = new LinearLayout(activity);
        for (String label : List.of("Photos & video", "Audio", "Files")) {
            Button tab = button(label);
            tabs.addView(tab, new LinearLayout.LayoutParams(0, -2, 1));
            gallery.tabs.add(tab);
        }
        for (ChatMediaPage.Kind kind : ChatMediaPage.Kind.values()) {
            gallery.tabs.get(kind.ordinal()).setOnClickListener(v -> select(gallery, kind));
        }
        root.addView(tabs);
        root.addView(gallery.status);
        root.addView(gallery.grid, new LinearLayout.LayoutParams(-1, 0, 1));
        gallery.grid.setVerticalSpacing(dp(6));
        gallery.grid.setHorizontalSpacing(dp(6));
        gallery.grid.setStretchMode(GridView.STRETCH_COLUMN_WIDTH);
        gallery.grid.setOnScrollListener(new AbsListView.OnScrollListener() {
            @Override public void onScrollStateChanged(AbsListView view, int state) {}

            @Override public void onScroll(AbsListView view, int first, int visible, int total) {
                thumbnails.refresh();
                if (first + visible >= total - 3) readMore(gallery);
            }
        });
        dialog.setContentView(root);
        dialog.setOnDismissListener(d -> {
            if (active == gallery) clear();
        });
        Window window = dialog.getWindow();
        if (window != null) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            window.setBackgroundDrawable(new ColorDrawable(background));
        }
        dialog.show();
        if (window != null) window.setLayout(-1, -1);
        select(gallery, ChatMediaPage.Kind.VISUAL);
    }

    boolean displays(Vault vault, String chat) {
        Gallery gallery = active;
        return gallery != null && gallery.vault == vault && gallery.chat.equals(chat)
                && gallery.dialog.isShowing();
    }

    void close() {
        Gallery gallery = active;
        if (gallery == null) return;
        clear();
        gallery.dialog.dismiss();
    }

    private void clear() {
        Gallery gallery = active;
        active = null;
        gallery.grid.setAdapter(null);
        gallery.items.clear();
        thumbnails.clear();
    }

    private void select(Gallery gallery, ChatMediaPage.Kind kind) {
        gallery.version++;
        gallery.kind = kind;
        gallery.next = 0;
        gallery.loading = false;
        gallery.exhausted = false;
        gallery.items.clear();
        thumbnails.clear();
        for (ChatMediaPage.Kind tab : ChatMediaPage.Kind.values()) {
            Button button = gallery.tabs.get(tab.ordinal());
            button.setSelected(tab == kind);
            button.setBackgroundTintList(ColorStateList.valueOf(tab == kind ? accent : surface));
        }
        gallery.grid.setNumColumns(kind == ChatMediaPage.Kind.VISUAL ? 3 : 1);
        gallery.grid.setAdapter(new Tiles(gallery));
        readMore(gallery);
    }

    private void readMore(Gallery gallery) {
        if (active != gallery || gallery.kind == null || gallery.loading || gallery.exhausted) return;
        gallery.loading = true;
        int version = gallery.version;
        int offset = gallery.next;
        ChatMediaPage.Kind kind = gallery.kind;
        if (gallery.items.isEmpty()) gallery.status.setText("Finding attachments…");
        io.execute(() -> {
            ChatMediaPage.Page page;
            try {
                page = ChatMediaPage.read(gallery.vault, gallery.chat, kind, offset);
            } catch (Exception failure) {
                page = null;
            }
            ChatMediaPage.Page result = page;
            activity.runOnUiThread(() -> {
                if (active != gallery || gallery.version != version) return;
                gallery.loading = false;
                if (result == null) {
                    gallery.exhausted = true;
                    gallery.status.setText("Could not load attachments.");
                    gallery.status.setVisibility(View.VISIBLE);
                    return;
                }
                gallery.next = result.nextOffset();
                gallery.exhausted = result.exhausted();
                gallery.items.addAll(result.items());
                ((BaseAdapter) gallery.grid.getAdapter()).notifyDataSetChanged();
                gallery.status.setVisibility(gallery.items.isEmpty() ? View.VISIBLE : View.GONE);
                if (gallery.items.isEmpty() && gallery.exhausted) {
                    gallery.status.setText("No attachments in this category.");
                } else if (result.items().isEmpty()) {
                    gallery.grid.post(() -> readMore(gallery));
                }
            });
        });
    }

    private final class Gallery {
        final Dialog dialog = new Dialog(activity);
        final GridView grid = new GridView(activity);
        final TextView status = text("", 14);
        final List<Button> tabs = new ArrayList<>();
        final List<ChatMediaPage.Item> items = new ArrayList<>();
        final Vault vault;
        final String chat;
        final Consumer<ChatMediaPage.Item> open;
        ChatMediaPage.Kind kind;
        int next, version;
        boolean loading, exhausted;

        Gallery(Vault vault, String chat, Consumer<ChatMediaPage.Item> open) {
            this.vault = vault;
            this.chat = chat;
            this.open = open;
        }
    }

    private final class Tiles extends BaseAdapter {
        private final Gallery gallery;

        Tiles(Gallery gallery) { this.gallery = gallery; }
        @Override public int getCount() { return gallery.items.size(); }
        @Override public ChatMediaPage.Item getItem(int position) { return gallery.items.get(position); }
        @Override public long getItemId(int position) { return position; }

        @Override public View getView(int position, View oldView, ViewGroup parent) {
            ChatMediaPage.Item item = getItem(position);
            Runnable open = () -> {
                if (active == gallery) gallery.open.accept(item);
            };
            if (gallery.kind == ChatMediaPage.Kind.VISUAL) {
                View tile = thumbnails.galleryTile(
                        gallery.vault, gallery.chat, item, surface, foreground, open);
                tile.setLayoutParams(new AbsListView.LayoutParams(-1, dp(112)));
                return tile;
            }

            String name = AttachmentFileSave.displayName(item.name());
            if (name == null) {
                name = gallery.kind == ChatMediaPage.Kind.AUDIO
                        ? "Audio attachment" : AttachmentFileSave.suggestedName(null, item.mime());
            }
            Button file = button(name);
            file.setMaxLines(2);
            file.setOnClickListener(v -> open.run());
            file.setLayoutParams(new AbsListView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT));
            return file;
        }
    }

    private Button button(String label) {
        Button button = new Button(activity);
        button.setAllCaps(false);
        button.setText(label);
        button.setTextColor(foreground);
        return button;
    }

    private TextView text(String label, int size) {
        TextView text = new TextView(activity);
        text.setText(label);
        text.setTextSize(size);
        text.setTextColor(foreground);
        text.setPadding(dp(8), dp(6), dp(8), dp(6));
        return text;
    }

    private int dp(int n) { return Math.round(n * activity.getResources().getDisplayMetrics().density); }
}
