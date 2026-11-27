package org.signalarchiver.viewer;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Rect;
import android.graphics.drawable.GradientDrawable;
import android.media.MediaMetadataRetriever;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.util.LruCache;
import android.view.Gravity;
import android.view.TextureView;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.SeekBar;
import android.widget.TextView;
import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.IntConsumer;
import org.signalarchiver.viewer.store.Vault;

/** Visible rows get previews from the archive. Images and playback state stay in memory. */
final class InlineMedia {
    private enum Kind { PHOTO, VIDEO, AUDIO, FILE, UNKNOWN }

    private static final int FIRST_PARTS = 6;
    private static final int MAX_REQUESTS = 2;
    private static final int CACHE_BYTES = 12 * 1024 * 1024;
    private static final int MAX_POSTER_EDGE = 768;
    private static final int MAX_VIDEO_DECODE_PIXELS = 20_000_000;
    private static final ThreadPoolExecutor DECODERS = new ThreadPoolExecutor(
            2, 2, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(4), runnable -> {
                Thread t = new Thread(runnable, "inline-media");
                t.setDaemon(true);
                t.setPriority(Thread.MIN_PRIORITY + 1);
                return t;
            });

    static { DECODERS.allowCoreThreadTimeOut(true); }

    private final Activity activity;
    private final Executor io;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final InlinePlayback playback;
    private final Set<Tile> attached = new LinkedHashSet<>();
    private final LruCache<Key, Preview> cache = new LruCache<>(CACHE_BYTES) {
        @Override protected int sizeOf(Key key, Preview preview) {
            return Math.max(16_384, preview.bitmap == null ? 0 : preview.bitmap.getAllocationByteCount());
        }
    };
    private final int panelWidth;
    private int requests, epoch;
    private boolean paused;

    InlineMedia(Activity activity, Executor io, int bubbleWidth) {
        this.activity = activity;
        this.io = io;
        playback = new InlinePlayback(io);
        panelWidth = Math.min(dp(276), Math.max(dp(136), bubbleWidth - dp(24)));
    }

    void bind(LinearLayout view, Vault vault, String chat, String message,
              List<Vault.AttachmentInfo> parts, int panelColor, int foreground, IntConsumer photoOpen) {
        String id = chat == null || message == null ? null : message;
        if (view.getTag() instanceof Binding old && old.epoch == epoch && old.vault == vault
                && java.util.Objects.equals(old.chat, chat) && java.util.Objects.equals(old.message, id)
                && old.parts.equals(parts)) return;

        view.removeAllViews();
        view.setTag(null);
        if (vault == null || id == null || parts.isEmpty()) {
            view.setVisibility(View.GONE);
            return;
        }
        view.setVisibility(View.VISIBLE);
        Binding binding = new Binding(vault, chat, id, parts, epoch, panelColor, foreground, photoOpen);
        view.setTag(binding);
        append(view, binding, 0);
    }

    private void append(LinearLayout parent, Binding b, int from) {
        int end = Math.min(from + FIRST_PARTS, b.parts.size());
        for (int i = from; i < end; i++) {
            Tile tile = new Tile(b, i, b.parts.get(i), false);
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(panelWidth, ViewGroup.LayoutParams.WRAP_CONTENT);
            params.topMargin = dp(4);
            parent.addView(tile, params);
        }
        if (end < b.parts.size()) {
            Button more = control("Show " + Math.min(FIRST_PARTS, b.parts.size() - end) + " more attachments");
            more.setTextColor(b.foreground);
            more.setOnClickListener(v -> {
                if (parent.getTag() != b || b.epoch != epoch) return;
                parent.removeView(v);
                append(parent, b, end);
            });
            parent.addView(more, new LinearLayout.LayoutParams(panelWidth, ViewGroup.LayoutParams.WRAP_CONTENT));
        }
        parent.post(this::refresh);
    }

    View galleryTile(Vault vault, String chat, ChatMediaPage.Item item, int panel, int foreground,
                     Runnable open) {
        Binding binding = new Binding(vault, chat, item.messageId(), List.of(), epoch, panel,
                foreground, index -> open.run());
        return new Tile(binding, item.index(), new Vault.AttachmentInfo(item.mime(), item.name(), 0), true);
    }

    void refresh() {
        if (paused) return;
        playback.stopIfHidden();
        for (Tile tile : attached) {
            if (!tile.visible()) {
                tile.cancelPreview();
                continue;
            }
            if (tile.done || tile.job != null || !tile.wantsPreview()) continue;
            Preview known = cache.get(tile.key);
            if (known != null) {
                tile.apply(known);
            } else if (requests < MAX_REQUESTS) {
                queue(tile);
            }
        }
    }

    void pause() {
        paused = true;
        playback.stop(InlinePlayback.State.IDLE);
        for (Tile tile : attached) tile.cancelPreview();
    }

    void resume() {
        paused = false;
        refresh();
    }

    void stopPlayback() { playback.stop(InlinePlayback.State.IDLE); }

    void clear() {
        epoch++;
        stopPlayback();
        cache.evictAll();
        for (Tile tile : attached) {
            tile.cancelPreview();
            if (tile.poster != null) tile.poster.setImageDrawable(null);
        }
        attached.clear();
    }

    private void queue(Tile tile) {
        Job job = new Job(tile);
        tile.job = job;
        requests++;
        try {
            io.execute(() -> {
                Vault.Attachment data = null;
                if (!job.cancelled) {
                    try { data = tile.open(); } catch (Exception ignored) {}
                }
                if (data == null || job.cancelled) {
                    if (data != null) data.close();
                    finish(job, null);
                    return;
                }
                Vault.Attachment input = data;
                try { DECODERS.execute(() -> finish(job, decode(job, input))); }
                catch (RuntimeException e) { input.close(); finish(job, null); }
            });
        } catch (RuntimeException e) { finish(job, null); }
    }

    private Preview decode(Job job, Vault.Attachment attachment) {
        try (var input = new VaultMediaInput(attachment, () -> job.cancelled)) {
            if (job.cancelled) return null;
            Kind kind = kind(attachment.mime);
            int edge = Math.min(MAX_POSTER_EDGE, panelWidth);
            Bitmap image = switch (kind) {
                case PHOTO -> MediaPreview.decodeScaledImage(input::sequential, edge, edge);
                case VIDEO -> videoPoster(input, edge);
                default -> null;
            };
            return new Preview(kind, image);
        } catch (RuntimeException | OutOfMemoryError e) {
            return null;
        }
    }

    private static Bitmap videoPoster(VaultMediaInput input, int edge) {
        MediaMetadataRetriever retriever = new MediaMetadataRetriever();
        try {
            retriever.setDataSource(input);
            int width = Integer.parseInt(retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH));
            int height = Integer.parseInt(retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT));
            if (width <= 0 || height <= 0 || (long) width * height > MAX_VIDEO_DECODE_PIXELS) return null;
            if (Build.VERSION.SDK_INT >= 27) {
                return retriever.getScaledFrameAtTime(-1, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, edge, edge);
            }
            if ((long) width * height > 2_500_000L) return null;
            Bitmap frame = retriever.getFrameAtTime();
            if (frame == null || Math.max(frame.getWidth(), frame.getHeight()) <= edge) return frame;
            float scale = (float) edge / Math.max(frame.getWidth(), frame.getHeight());
            try {
                return Bitmap.createScaledBitmap(frame, Math.max(1, Math.round(frame.getWidth() * scale)),
                        Math.max(1, Math.round(frame.getHeight() * scale)), true);
            } finally { frame.recycle(); }
        } finally {
            try { retriever.release(); } catch (IOException | RuntimeException ignored) {}
        }
    }

    private void finish(Job job, Preview preview) {
        main.post(() -> {
            requests--;
            Tile tile = job.tile;
            if (tile.job == job) tile.job = null;
            if (job.cancelled || !tile.visible()) {
                if (preview != null && preview.bitmap != null) preview.bitmap.recycle();
            } else if (preview == null) {
                tile.done = true;
                tile.unavailable();
            } else {
                cache.put(tile.key, preview);
                tile.apply(preview);
            }
            refresh();
        });
    }

    private static Kind kind(String mime) {
        if (mime == null || mime.isBlank()) return Kind.UNKNOWN;
        String s = mime.trim().toLowerCase(Locale.ROOT);
        if (s.startsWith("image/")) return Kind.PHOTO;
        if (s.startsWith("video/")) return Kind.VIDEO;
        if (s.startsWith("audio/")) return Kind.AUDIO;
        return Kind.FILE;
    }

    private record Key(Vault vault, String chat, String message, int part) {}
    private record Preview(Kind kind, Bitmap bitmap) {}
    private record Binding(Vault vault, String chat, String message, List<Vault.AttachmentInfo> parts,
                           int epoch, int panel, int foreground, IntConsumer photoOpen) {}

    private static final class Job {
        final Tile tile;
        volatile boolean cancelled;
        Job(Tile tile) { this.tile = tile; }
    }

    private final class Tile extends LinearLayout implements InlinePlayback.Target {
        final Binding binding;
        final int index;
        final Key key;
        final Vault.AttachmentInfo part;
        final boolean gallery;
        private final Rect clip = new Rect();
        Kind type;
        Job job;
        FrameLayout frame;
        ImageView poster;
        TextView label;
        Button play;
        SeekBar seek;
        TextView time;
        boolean dragging, done;

        Tile(Binding binding, int index, Vault.AttachmentInfo part, boolean gallery) {
            super(activity);
            this.binding = binding;
            this.index = index;
            key = new Key(binding.vault, binding.chat, binding.message, index);
            this.part = part;
            this.gallery = gallery;
            setOrientation(VERTICAL);
            setBackground(rounded(binding.panel));
            setClipToOutline(true);
            render(kind(part.mime()));
            if (gallery) {
                setContentDescription(name(type == Kind.VIDEO ? "Video" : "Photo"));
                setFocusable(true);
                setOnClickListener(v -> binding.photoOpen.accept(index));
            }
            addOnAttachStateChangeListener(new OnAttachStateChangeListener() {
                @Override public void onViewAttachedToWindow(View v) {
                    if (binding.epoch == epoch) {
                        attached.add(Tile.this);
                        post(InlineMedia.this::refresh);
                    }
                }
                @Override public void onViewDetachedFromWindow(View v) {
                    attached.remove(Tile.this);
                    cancelPreview();
                    if (playback.owns(Tile.this)) playback.stop(InlinePlayback.State.IDLE);
                    if (poster != null) {
                        poster.setImageDrawable(null);
                        done = false;
                        label.setText(type == Kind.VIDEO ? "Video" : "Loading photo…");
                        label.setVisibility(VISIBLE);
                    }
                }
            });
        }

        @Override public boolean visible() {
            return !paused && binding.epoch == epoch && isAttachedToWindow() && isShown()
                    && getGlobalVisibleRect(clip) && clip.height() > 0;
        }

        void cancelPreview() {
            if (job == null) return;
            job.cancelled = true;
            job = null;
        }

        boolean wantsPreview() { return type == Kind.PHOTO || type == Kind.VIDEO || type == Kind.UNKNOWN; }
        Vault.Attachment open() throws Exception { return binding.vault.openAttachment(binding.chat, binding.message, index); }

        void apply(Preview preview) {
            if (preview.kind != type) render(preview.kind);
            done = true;
            if (poster != null) {
                poster.setImageBitmap(preview.bitmap);
                if (preview.bitmap == null) unavailable();
                else label.setVisibility(GONE);
                if (!gallery && type == Kind.PHOTO && preview.bitmap != null) {
                    poster.setOnClickListener(v -> { if (visible()) binding.photoOpen.accept(index); });
                }
            }
        }

        void unavailable() {
            label.setText(type == Kind.PHOTO ? "Photo preview unavailable"
                    : type == Kind.VIDEO ? "Video" : name("File") + " · " + size(part.size()));
            label.setVisibility(VISIBLE);
        }

        private void render(Kind kind) {
            type = kind;
            removeAllViews();
            frame = null;
            poster = null;
            play = null;
            seek = null;
            time = null;
            label = caption();
            if (kind == Kind.PHOTO || kind == Kind.VIDEO || kind == Kind.UNKNOWN) {
                frame = new FrameLayout(activity);
                frame.setBackgroundColor(Color.argb(25, 0, 0, 0));
                int height = gallery ? dp(112)
                        : kind == Kind.VIDEO ? Math.round(panelWidth * 9f / 16) : Math.min(dp(206), panelWidth);
                addView(frame, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, height));
                poster = new ImageView(activity);
                poster.setScaleType(gallery ? ImageView.ScaleType.CENTER_CROP : ImageView.ScaleType.FIT_CENTER);
                poster.setContentDescription(name(kind == Kind.VIDEO ? "Video preview" : "Photo"));
                frame.addView(poster, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));
                label.setGravity(Gravity.CENTER);
                label.setText(kind == Kind.VIDEO ? "Video" : kind == Kind.PHOTO ? "Loading photo…" : "Loading attachment…");
                frame.addView(label, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT));
            } else {
                String typeLabel = kind == Kind.FILE && part.mime() != null ? "\n" + part.mime() : "";
                label.setText(name(kind == Kind.AUDIO ? "Audio" : "File") + typeLabel + " · " + size(part.size()));
                addView(label);
            }
            if (!gallery && (kind == Kind.AUDIO || kind == Kind.VIDEO)) controls();
            if (!gallery && kind == Kind.VIDEO) {
                Button full = control("Open video");
                full.setTextColor(binding.foreground);
                full.setOnClickListener(v -> binding.photoOpen.accept(index));
                addView(full);
            }
        }

        private TextView caption() {
            TextView text = new TextView(activity);
            text.setTextColor(binding.foreground);
            text.setTextSize(14);
            text.setPadding(dp(10), dp(7), dp(10), dp(7));
            text.setMaxLines(2);
            text.setEllipsize(TextUtils.TruncateAt.END);
            return text;
        }

        private void controls() {
            LinearLayout line = new LinearLayout(activity);
            line.setOrientation(HORIZONTAL);
            line.setGravity(Gravity.CENTER_VERTICAL);
            line.setPadding(dp(8), 0, dp(8), 0);
            play = control(type == Kind.VIDEO ? "Play video" : "Play audio");
            play.setTextColor(binding.foreground);
            play.setOnClickListener(v -> playback.toggle(this, this::open));
            line.addView(play);
            seek = new SeekBar(activity);
            seek.setContentDescription("Playback position");
            seek.setVisibility(GONE);
            seek.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
                @Override public void onStartTrackingTouch(SeekBar bar) { dragging = true; }
                @Override public void onStopTrackingTouch(SeekBar bar) {
                    dragging = false;
                    playback.seek(Tile.this, bar.getProgress());
                }
                @Override public void onProgressChanged(SeekBar bar, int value, boolean fromUser) {}
            });
            line.addView(seek, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            time = caption();
            time.setTextSize(12);
            time.setVisibility(GONE);
            line.addView(time);
            addView(line, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        }

        @Override public boolean video() { return type == Kind.VIDEO; }

        @Override public TextureView createVideoView() {
            TextureView view = new TextureView(activity);
            frame.addView(view, 0, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));
            return view;
        }

        @Override public void removeVideoView(TextureView view) {
            if (frame != null) frame.removeView(view);
            if (poster != null) poster.setVisibility(VISIBLE);
        }

        @Override public void videoFrameVisible() {
            if (poster != null) poster.setVisibility(INVISIBLE);
            label.setVisibility(GONE);
        }

        @Override public void update(InlinePlayback.State state, int position, int duration) {
            if (play == null) return;
            play.setEnabled(state != InlinePlayback.State.LOADING);
            play.setText(switch (state) {
                case LOADING -> "Loading…";
                case PLAYING -> "Pause";
                case PAUSED -> "Resume";
                case UNAVAILABLE -> "Try again";
                case IDLE -> video() ? "Play video" : "Play audio";
            });
            seek.setVisibility(duration > 0 ? VISIBLE : GONE);
            time.setVisibility(duration > 0 || state == InlinePlayback.State.UNAVAILABLE ? VISIBLE : GONE);
            time.setText(state == InlinePlayback.State.UNAVAILABLE ? "Unavailable" : clock(position) + " / " + clock(duration));
            if (duration > 0 && !dragging) {
                seek.setMax(duration);
                seek.setProgress(position);
            }
        }

        String name(String fallback) { return part.name() == null || part.name().isBlank() ? fallback : part.name(); }
    }

    private static String clock(int millis) {
        int seconds = Math.max(0, millis) / 1_000;
        return String.format(Locale.ROOT, "%d:%02d", seconds / 60, seconds % 60);
    }

    private static String size(long bytes) {
        if (bytes < 1024) return bytes + " B";
        double kb = bytes / 1024d;
        return kb < 1024 ? String.format(Locale.ROOT, "%.1f KB", kb)
                : String.format(Locale.ROOT, "%.1f MB", kb / 1024);
    }

    private int dp(float n) { return Math.round(n * activity.getResources().getDisplayMetrics().density); }

    private GradientDrawable rounded(int color) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(8));
        return shape;
    }

    private Button control(String title) {
        Button button = new Button(activity, null, android.R.attr.borderlessButtonStyle);
        button.setAllCaps(false);
        button.setText(title);
        button.setMinHeight(dp(48));
        return button;
    }
}
