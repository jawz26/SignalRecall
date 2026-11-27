package org.signalarchiver.viewer;

import android.app.Activity;
import android.app.Application;
import android.app.Dialog;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.media.AudioAttributes;
import android.media.MediaDataSource;
import android.media.MediaPlayer;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import java.io.IOException;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.signalarchiver.viewer.store.Vault;

/**
 * Offline preview from authenticated inline bytes or encrypted vault chunks.
 */
public final class MediaPreview {
    interface Navigation {
        void move(boolean previousInGallery);
        void closed();
    }

    private static final int MAX_INPUT_BYTES = 1 << 20;
    private static final int MAX_MIME_DISPLAY = 60;
    private static final int MAX_IMAGE_DIMENSION = 12000;
    private static final long MAX_SOURCE_PIXELS = 24_000_000L;
    private static final int MAX_DECODED_DIMENSION = 4096;
    private static final long MAX_DECODED_PIXELS = 12_000_000L;
    private static final int MAX_SAMPLE_SIZE = 1024;
    private static final long PREPARE_TIMEOUT_MS = 12_000L;

    private static final ThreadFactory DECODE_THREAD_FACTORY = new ThreadFactory() {
        private final AtomicInteger counter = new AtomicInteger();

        @Override
        public Thread newThread(Runnable runnable) {
            Thread thread = new Thread(runnable, "media-preview-decode-" + counter.incrementAndGet());
            thread.setDaemon(true);
            thread.setPriority(Math.max(Thread.MIN_PRIORITY, Thread.NORM_PRIORITY - 1));
            return thread;
        }
    };

    private static final ExecutorService DECODE_EXECUTOR = createDecodeExecutor();

    private static ExecutorService createDecodeExecutor() {
        ThreadPoolExecutor executor = new ThreadPoolExecutor(
                2,
                2,
                30L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<Runnable>(4),
                DECODE_THREAD_FACTORY,
                new ThreadPoolExecutor.AbortPolicy());
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }

    private final Activity host;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Application.ActivityLifecycleCallbacks lifecycleCallbacks;

    private boolean lifecycleRegistered;
    private Session currentSession;
    private Navigation navigation;
    private long nextSessionId;
    private long activeSessionId;

    public MediaPreview(Activity host) {
        if (host == null) {
            throw new IllegalArgumentException("host == null");
        }
        this.host = host;
        this.lifecycleCallbacks = new Application.ActivityLifecycleCallbacks() {
            @Override
            public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
            }

            @Override
            public void onActivityStarted(Activity activity) {
            }

            @Override
            public void onActivityResumed(Activity activity) {
            }

            @Override
            public void onActivityPaused(Activity activity) {
                if (activity == host) {
                    pauseForBackground(currentSession);
                }
            }

            @Override
            public void onActivityStopped(Activity activity) {
                if (activity == host) {
                    closeInternal(true);
                }
            }

            @Override
            public void onActivitySaveInstanceState(Activity activity, Bundle outState) {
            }

            @Override
            public void onActivityDestroyed(Activity activity) {
                if (activity == host) {
                    closeInternal(true);
                }
            }
        };
    }

    void open(Vault.Attachment data, String fileName, Navigation navigation) {
        if (host.isFinishing() || host.isDestroyed()) {
            wipeAttachment(data);
            return;
        }

        closeInternal(true);
        this.navigation = navigation;

        String mime = data == null ? null : data.mime;
        byte[] bytes = data == null ? null : data.bytes;
        long byteCount = data == null ? 0 : data.size;
        Kind kind = kindOf(mime);
        String mimeLabel = boundedMime(mime);
        Theme theme = Theme.from(host);

        String problem = null;
        Bytes buffer = null;

        if (byteCount == 0) {
            wipeAttachment(data);
            problem = "This item contains no previewable data.";
        } else if (bytes != null && bytes.length > MAX_INPUT_BYTES) {
            wipeAttachment(data);
            problem = "This item is too large to preview.";
        } else if (kind == Kind.UNKNOWN) {
            wipeAttachment(data);
            problem = "This file type is not supported for preview.";
        } else {
            buffer = new Bytes(data);
        }

        int[] targets = calculateImageTargets();
        long sessionId = ++nextSessionId;
        Session session = new Session(
                sessionId,
                kind,
                mimeLabel,
                AttachmentFileSave.displayName(fileName),
                byteCount,
                buffer,
                theme,
                targets[0],
                targets[1]);

        currentSession = session;
        activeSessionId = sessionId;
        ensureLifecycleRegistered();

        try {
            showDialog(session);
        } catch (RuntimeException e) {
            closeInternal(true);
            return;
        }

        if (problem != null) {
            showUnavailable(session, problem);
            return;
        }

        if (kind == Kind.IMAGE) {
            beginImage(session);
            return;
        }

        if (kind == Kind.AUDIO || kind == Kind.VIDEO) {
            prepareMedia(session);
            return;
        }

        showUnavailable(session, "This file type is not supported for preview.");
    }

    public void close() {
        closeInternal(true);
    }

    boolean isOpen(Navigation expected) {
        return navigation == expected && currentSession != null;
    }

    private void showDialog(Session session) {
        final Theme theme = session.theme;
        Navigation controls = navigation;
        final Dialog dialog = new Dialog(host) {
            private float downX, downY;
            private boolean singleTouch;

            @Override public boolean dispatchTouchEvent(MotionEvent event) {
                switch (event.getActionMasked()) {
                    case MotionEvent.ACTION_DOWN:
                        downX = event.getX();
                        downY = event.getY();
                        singleTouch = true;
                        break;
                    case MotionEvent.ACTION_POINTER_DOWN:
                    case MotionEvent.ACTION_CANCEL:
                        singleTouch = false;
                        break;
                    case MotionEvent.ACTION_UP:
                        float dx = event.getX() - downX;
                        float dy = event.getY() - downY;
                        if (singleTouch && controls != null && Math.abs(dx) >= dp(48)
                                && Math.abs(dx) > 1.5f * Math.abs(dy)) {
                            MotionEvent cancel = MotionEvent.obtain(event);
                            cancel.setAction(MotionEvent.ACTION_CANCEL);
                            try {
                                super.dispatchTouchEvent(cancel);
                            } finally {
                                cancel.recycle();
                            }
                            controls.move(dx > 0);
                            return true;
                        }
                        break;
                }
                return super.dispatchTouchEvent(event);
            }
        };
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        int padding = dp(20);
        LinearLayout root = new LinearLayout(host);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(padding, padding, padding, padding);
        root.setBackgroundColor(theme.background);

        TextView title = new TextView(host);
        title.setText(titleFor(session.kind));
        title.setTextColor(theme.text);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setSingleLine(true);
        title.setEllipsize(TextUtils.TruncateAt.END);
        root.addView(title, new LinearLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT));
        session.titleView = title;

        TextView meta = new TextView(host);
        meta.setText(buildMeta(session));
        meta.setTextColor(theme.secondary);
        meta.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        meta.setMaxLines(2);
        meta.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams metaParams = new LinearLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT);
        metaParams.topMargin = dp(4);
        metaParams.bottomMargin = dp(12);
        root.addView(meta, metaParams);

        FrameLayout mediaArea = new FrameLayout(host);
        LinearLayout.LayoutParams mediaParams = new LinearLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                0, 1f);
        mediaParams.bottomMargin = dp(12);
        root.addView(mediaArea, mediaParams);

        ImageView image = new ImageView(host);
        image.setAdjustViewBounds(true);
        image.setScaleType(ImageView.ScaleType.FIT_CENTER);
        image.setMaxWidth(session.maxImageW);
        image.setMaxHeight(session.maxImageH);
        image.setMinimumHeight(Math.min(dp(160), session.maxImageH));
        image.setContentDescription("Photo preview");
        image.setVisibility(session.kind == Kind.IMAGE ? View.VISIBLE : View.GONE);
        mediaArea.addView(image, new FrameLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT, Gravity.CENTER));
        session.imageView = image;

        int mediaHeight = calculateMediaHeight();

        TextView audioArt = new TextView(host);
        audioArt.setText("Audio");
        audioArt.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        audioArt.setTypeface(Typeface.DEFAULT_BOLD);
        audioArt.setTextColor(theme.accent);
        audioArt.setGravity(Gravity.CENTER);
        audioArt.setContentDescription("Audio preview");
        GradientDrawable audioBackground = new GradientDrawable();
        audioBackground.setColor(theme.controlSurface);
        audioBackground.setCornerRadius(dp(16));
        audioArt.setBackground(audioBackground);
        audioArt.setVisibility(session.kind == Kind.AUDIO ? View.VISIBLE : View.GONE);
        mediaArea.addView(audioArt, new FrameLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                mediaHeight, Gravity.CENTER));
        session.audioArt = audioArt;

        SurfaceView surfaceView = new SurfaceView(host);
        surfaceView.setSecure(true);
        surfaceView.setContentDescription("Video preview");
        surfaceView.setVisibility(session.kind == Kind.VIDEO ? View.VISIBLE : View.GONE);
        mediaArea.addView(surfaceView, new FrameLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT, Gravity.CENTER));
        session.surfaceView = surfaceView;

        SurfaceHolder holder = surfaceView.getHolder();
        session.surfaceHolder = holder;
        holder.addCallback(new SurfaceHolder.Callback() {
            @Override
            public void surfaceCreated(SurfaceHolder surfaceHolder) {
                if (currentSession == session && !session.closed) {
                    attachSurface(session);
                }
            }

            @Override
            public void surfaceChanged(
                    SurfaceHolder surfaceHolder,
                    int format,
                    int width,
                    int height) {
                if (currentSession == session && !session.closed && !session.surfaceReady) {
                    attachSurface(session);
                }
            }

            @Override
            public void surfaceDestroyed(SurfaceHolder surfaceHolder) {
                if (currentSession == session && !session.closed) {
                    detachSurface(session);
                }
            }
        });

        TextView status = new TextView(host);
        status.setTextColor(theme.secondary);
        status.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        status.setLineSpacing(0f, 1.15f);
        status.setMaxLines(4);
        status.setEllipsize(TextUtils.TruncateAt.END);

        String initialStatus;
        if (session.kind == Kind.IMAGE) {
            initialStatus = "Loading image...";
        } else if (session.kind == Kind.AUDIO || session.kind == Kind.VIDEO) {
            initialStatus = "Preparing media...";
        } else {
            initialStatus = "";
        }
        status.setText(initialStatus);
        status.setVisibility(initialStatus.isEmpty() ? View.GONE : View.VISIBLE);

        LinearLayout.LayoutParams statusParams = new LinearLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT);
        statusParams.bottomMargin = dp(8);
        root.addView(status, statusParams);
        session.statusView = status;

        ProgressBar progress = new ProgressBar(
                host,
                null,
                android.R.attr.progressBarStyleHorizontal);
        progress.setMax(1000);
        progress.setProgress(0);
        progress.setIndeterminate(true);
        progress.setProgressTintList(ColorStateList.valueOf(theme.accent));
        progress.setIndeterminateTintList(ColorStateList.valueOf(theme.accent));
        progress.setVisibility(
                session.kind == Kind.AUDIO || session.kind == Kind.VIDEO
                        ? View.VISIBLE
                        : View.GONE);

        LinearLayout.LayoutParams progressParams = new LinearLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT);
        progressParams.bottomMargin = dp(8);
        root.addView(progress, progressParams);
        session.progressBar = progress;

        LinearLayout buttons = new LinearLayout(host);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setGravity(Gravity.CENTER_VERTICAL);

        Button play = new Button(host);
        play.setText("Play");
        play.setContentDescription("Play media");
        styleButton(play, theme.accent, theme.onAccent);
        play.setMinWidth(dp(96));
        play.setEnabled(false);
        play.setAlpha(0.45f);
        play.setVisibility(
                session.kind == Kind.AUDIO || session.kind == Kind.VIDEO
                        ? View.VISIBLE
                        : View.GONE);
        play.setOnClickListener(v -> togglePlay(session));

        LinearLayout.LayoutParams playParams = new LinearLayout.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT);
        playParams.rightMargin = dp(8);
        buttons.addView(play, playParams);
        session.playButton = play;

        View spacer = new View(host);
        buttons.addView(spacer, new LinearLayout.LayoutParams(0, dp(1), 1f));

        Button close = new Button(host);
        close.setText("Close");
        close.setContentDescription("Close preview");
        styleButton(close, theme.controlSurface, theme.accent);
        close.setMinWidth(dp(72));
        close.setOnClickListener(v -> closeInternal(true));
        buttons.addView(close, new LinearLayout.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT));

        root.addView(buttons, new LinearLayout.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT));

        if (controls != null) {
            LinearLayout arrows = new LinearLayout(host);
            addNavigationButton(arrows, "Previous", true, controls, theme);
            addNavigationButton(arrows, "Next", false, controls, theme);
            root.addView(arrows);
        }
        dialog.setContentView(root, new ViewGroup.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT));
        dialog.setCancelable(true);
        dialog.setCanceledOnTouchOutside(false);

        Window window = dialog.getWindow();
        if (window != null) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            window.setBackgroundDrawable(new ColorDrawable(theme.background));
            window.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
            window.setDimAmount(0.55f);
        }

        session.dialog = dialog;
        dialog.setOnDismissListener(d -> {
            if (currentSession == session) {
                closeInternal(false);
            }
        });

        dialog.show();

        Window shownWindow = dialog.getWindow();
        if (shownWindow != null) {
            shownWindow.setLayout(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.MATCH_PARENT);
        }
    }

    private void addNavigationButton(LinearLayout row, String label, boolean previousInGallery,
                                     Navigation controls, Theme theme) {
        Button button = new Button(host);
        button.setText(label);
        styleButton(button, theme.controlSurface, theme.accent);
        button.setOnClickListener(v -> controls.move(previousInGallery));
        row.addView(button, new LinearLayout.LayoutParams(0, WindowManager.LayoutParams.WRAP_CONTENT, 1f));
    }

    private void styleButton(Button button, int background, int foreground) {
        button.setAllCaps(false);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        button.setTextColor(foreground);
        button.setBackgroundTintList(ColorStateList.valueOf(background));
        button.setMinHeight(dp(48));
        button.setMinWidth(dp(48));
        int horizontal = dp(16);
        button.setPadding(horizontal, 0, horizontal, 0);
    }

    private void beginImage(final Session session) {
        if (!isCurrent(session)) {
            return;
        }
        if (session.buffer == null) {
            showUnavailable(session, "This image could not be read.");
            return;
        }

        try {
            DECODE_EXECUTOR.execute(() -> decodeImage(session));
        } catch (RejectedExecutionException e) {
            showUnavailable(session, "The preview service is busy. Try again.");
        }
    }

    private void decodeImage(final Session session) {
        final Bytes buffer = session.buffer;
        if (buffer == null) {
            mainHandler.post(() -> applyImage(session, null));
            return;
        }

        Bitmap bitmap = null;

        synchronized (buffer.lock) {
            if (buffer.closed) {
                return;
            }
            if (session.closed) {
                buffer.wipeLocked();
                return;
            }

            try {
                bitmap = decodeScaledImage(
                        buffer::imageInput,
                        session.maxImageW,
                        session.maxImageH);
            } catch (RuntimeException | OutOfMemoryError e) {
                bitmap = null;
            } finally {
                buffer.wipeLocked();
            }
        }

        if (session.closed) {
            recycle(bitmap);
            return;
        }

        final Bitmap result = bitmap;
        boolean posted = mainHandler.post(() -> applyImage(session, result));
        if (!posted) {
            recycle(result);
        }
    }

    private void applyImage(Session session, Bitmap bitmap) {
        if (!isCurrent(session) || session.unavailable || session.kind != Kind.IMAGE) {
            recycle(bitmap);
            return;
        }

        if (bitmap == null) {
            showUnavailable(
                    session,
                    "This image could not be read. It may be damaged or unsupported.");
            return;
        }

        if (session.imageView == null) {
            recycle(bitmap);
            return;
        }

        Bitmap old = session.bitmap;
        session.bitmap = bitmap;
        session.imageView.setImageBitmap(bitmap);
        session.imageView.setVisibility(View.VISIBLE);

        if (session.statusView != null) {
            session.statusView.setVisibility(View.GONE);
        }

        if (old != null && old != bitmap) {
            recycle(old);
        }
    }

    private void prepareMedia(final Session session) {
        if (!isCurrent(session)) {
            return;
        }

        if (session.buffer == null || session.buffer.length() == 0) {
            showUnavailable(session, "This item contains no previewable data.");
            return;
        }

        try {
            MediaPlayer player = new MediaPlayer();
            session.player = player;

            AudioAttributes attributes = new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(session.kind == Kind.VIDEO
                            ? AudioAttributes.CONTENT_TYPE_MOVIE
                            : AudioAttributes.CONTENT_TYPE_MUSIC)
                    .build();
            player.setAudioAttributes(attributes);

            MediaDataSource source = session.buffer.stream == null
                    ? new InMemoryDataSource(session.buffer) : session.buffer.stream;
            session.dataSource = source;

            player.setOnPreparedListener(mediaPlayer -> onMediaPrepared(session, mediaPlayer));
            player.setOnCompletionListener(mediaPlayer -> onMediaCompleted(session, mediaPlayer));
            player.setOnErrorListener((mediaPlayer, what, extra) ->
                    onMediaError(session, mediaPlayer, what, extra));

            player.setDataSource(source);

            if (session.kind == Kind.VIDEO) {
                attachSurface(session);
                if (!isCurrent(session) || session.unavailable
                        || session.player != player) {
                    return;
                }
            }

            player.prepareAsync();
            schedulePrepareTimeout(session);
        } catch (Exception e) {
            if (isCurrent(session)) {
                showUnavailable(
                        session,
                        "This audio or video file could not be prepared on this device.");
            }
        }
    }

    private void onMediaPrepared(Session session, MediaPlayer player) {
        if (!isCurrent(session) || session.player != player || session.unavailable) {
            return;
        }

        clearPrepareTimeout(session);
        session.prepared = true;

        if (session.progressBar != null) {
            session.progressBar.setIndeterminate(false);
            session.progressBar.setMax(1000);
            session.progressBar.setProgress(0);
        }

        if (session.kind == Kind.VIDEO && !session.surfaceReady) {
            attachSurface(session);
            if (!isCurrent(session) || session.unavailable
                    || session.player != player) {
                return;
            }
        }

        updateMediaControls(session);

        if (session.statusView != null) {
            session.statusView.setTextColor(session.theme.secondary);
            if (session.kind == Kind.VIDEO && !session.surfaceReady) {
                session.statusView.setText("Preparing video display...");
            } else {
                session.statusView.setText("Ready. Press Play.");
            }
            session.statusView.setVisibility(View.VISIBLE);
        }
    }

    private void onMediaCompleted(Session session, MediaPlayer player) {
        if (!isCurrent(session) || session.player != player) {
            return;
        }

        session.playing = false;
        stopTicker(session);

        if (session.progressBar != null) {
            session.progressBar.setProgress(1000);
        }

        updateMediaControls(session);

        if (session.statusView != null) {
            session.statusView.setText("Playback finished.");
            session.statusView.setTextColor(session.theme.secondary);
            session.statusView.setVisibility(View.VISIBLE);
        }
    }

    private boolean onMediaError(
            Session session,
            MediaPlayer player,
            int what,
            int extra) {
        if (isCurrent(session) && session.player == player) {
            showUnavailable(
                    session,
                    "This audio or video file could not be played on this device.");
        }
        return true;
    }

    private void attachSurface(Session session) {
        if (!isCurrent(session)
                || session.kind != Kind.VIDEO
                || session.unavailable) {
            return;
        }

        MediaPlayer player = session.player;
        SurfaceHolder holder = session.surfaceHolder;
        if (player == null || holder == null) {
            return;
        }

        Surface surface = holder.getSurface();
        if (surface == null || !surface.isValid()) {
            return;
        }

        try {
            player.setSurface(surface);
            session.surfaceReady = true;
        } catch (RuntimeException e) {
            session.surfaceReady = false;
            showUnavailable(
                    session,
                    "This video could not be displayed on this device.");
            return;
        }

        updateMediaControls(session);

        if (session.prepared && session.statusView != null) {
            session.statusView.setText("Ready. Press Play.");
            session.statusView.setTextColor(session.theme.secondary);
            session.statusView.setVisibility(View.VISIBLE);
        }
    }

    private void detachSurface(Session session) {
        if (!isCurrent(session)) {
            return;
        }

        session.surfaceReady = false;
        MediaPlayer player = session.player;

        if (player != null) {
            if (session.playing) {
                try {
                    player.pause();
                } catch (RuntimeException ignored) {
                }
                session.playing = false;
                stopTicker(session);
            }

            try {
                player.setSurface(null);
            } catch (RuntimeException ignored) {
            }
        }

        updateMediaControls(session);
        updateProgress(session);

        if (!session.unavailable && player != null && session.statusView != null) {
            session.statusView.setText("Video display is not available.");
            session.statusView.setTextColor(session.theme.secondary);
            session.statusView.setVisibility(View.VISIBLE);
        }
    }

    private void togglePlay(Session session) {
        if (!isCurrent(session)
                || session.unavailable
                || session.player == null
                || !session.prepared) {
            return;
        }

        if (session.kind == Kind.VIDEO && !session.surfaceReady) {
            return;
        }

        MediaPlayer player = session.player;

        if (session.playing) {
            try {
                player.pause();
            } catch (RuntimeException e) {
                showUnavailable(
                        session,
                        "This media could not be paused on this device.");
                return;
            }

            session.playing = false;
            stopTicker(session);
            updateProgress(session);
            updateMediaControls(session);

            if (session.statusView != null) {
                session.statusView.setText("Paused.");
                session.statusView.setTextColor(session.theme.secondary);
                session.statusView.setVisibility(View.VISIBLE);
            }
            return;
        }

        try {
            int duration = player.getDuration();
            int position = player.getCurrentPosition();
            if (duration > 0 && position >= duration - 100) {
                player.seekTo(0);
            }
            player.start();
        } catch (RuntimeException e) {
            showUnavailable(
                    session,
                    "This media could not be played on this device.");
            return;
        }

        session.playing = true;

        if (session.progressBar != null) {
            session.progressBar.setIndeterminate(false);
        }
        if (session.statusView != null) {
            session.statusView.setVisibility(View.GONE);
        }

        updateMediaControls(session);
        startTicker(session);
    }

    private void pauseForBackground(Session session) {
        if (session == null
                || session.closed
                || session.player == null
                || !session.playing) {
            return;
        }

        try {
            session.player.pause();
        } catch (RuntimeException ignored) {
        }

        session.playing = false;
        stopTicker(session);
        updateProgress(session);
        updateMediaControls(session);

        if (session.statusView != null && !session.unavailable) {
            session.statusView.setText("Paused.");
            session.statusView.setTextColor(session.theme.secondary);
            session.statusView.setVisibility(View.VISIBLE);
        }
    }

    private void startTicker(final Session session) {
        stopTicker(session);

        session.ticker = new Runnable() {
            @Override
            public void run() {
                if (session.closed
                        || currentSession != session
                        || session.player == null
                        || !session.playing) {
                    return;
                }

                updateProgress(session);
                mainHandler.postDelayed(this, 250L);
            }
        };

        mainHandler.postDelayed(session.ticker, 250L);
    }

    private void stopTicker(Session session) {
        if (session != null && session.ticker != null) {
            mainHandler.removeCallbacks(session.ticker);
            session.ticker = null;
        }
    }

    private void updateProgress(Session session) {
        if (session == null
                || session.player == null
                || session.progressBar == null
                || session.unavailable) {
            return;
        }

        try {
            int duration = session.player.getDuration();
            int position = session.player.getCurrentPosition();
            if (duration > 0) {
                long scaled = ((long) position * 1000L) / duration;
                int progress = (int) Math.min(1000L, Math.max(0L, scaled));
                session.progressBar.setProgress(progress);
            }
        } catch (RuntimeException ignored) {
        }
    }

    private void updateMediaControls(Session session) {
        if (session == null || session.playButton == null) {
            return;
        }

        boolean ready = isCurrent(session)
                && !session.unavailable
                && session.prepared
                && session.player != null;

        if (session.kind == Kind.VIDEO) {
            ready = ready && session.surfaceReady;
        }

        session.playButton.setEnabled(ready);
        session.playButton.setAlpha(ready ? 1f : 0.45f);
        if (session.playing) {
            session.playButton.setText("Pause");
            session.playButton.setContentDescription("Pause media");
        } else {
            session.playButton.setText("Play");
            session.playButton.setContentDescription("Play media");
        }
    }

    private void schedulePrepareTimeout(final Session session) {
        clearPrepareTimeout(session);

        session.prepareTimeout = new Runnable() {
            @Override
            public void run() {
                if (isCurrent(session)
                        && !session.unavailable
                        && !session.prepared
                        && session.player != null) {
                    showUnavailable(
                            session,
                            "This media could not be prepared on this device.");
                }
            }
        };

        mainHandler.postDelayed(session.prepareTimeout, PREPARE_TIMEOUT_MS);
    }

    private void clearPrepareTimeout(Session session) {
        if (session != null && session.prepareTimeout != null) {
            mainHandler.removeCallbacks(session.prepareTimeout);
            session.prepareTimeout = null;
        }
    }

    private void showUnavailable(Session session, String message) {
        if (session == null
                || currentSession != session
                || session.closed) {
            return;
        }

        session.unavailable = true;
        session.playing = false;
        stopTicker(session);

        if (session.imageView != null) {
            session.imageView.setImageDrawable(null);
            session.imageView.setVisibility(View.GONE);
        }

        if (session.surfaceView != null) {
            session.surfaceView.setVisibility(View.GONE);
        }

        if (session.audioArt != null) {
            session.audioArt.setVisibility(View.GONE);
        }

        if (session.playButton != null) {
            session.playButton.setVisibility(View.GONE);
        }

        if (session.progressBar != null) {
            session.progressBar.setVisibility(View.GONE);
            session.progressBar.setIndeterminate(false);
        }

        Bitmap bitmap = session.bitmap;
        session.bitmap = null;
        recycle(bitmap);

        if (session.titleView != null) {
            session.titleView.setText("Preview unavailable");
        }

        if (session.statusView != null) {
            session.statusView.setText(message);
            session.statusView.setTextColor(session.theme.error);
            session.statusView.setVisibility(View.VISIBLE);
        }

        releaseMedia(session);
    }

    private void releaseMedia(Session session) {
        if (session == null) {
            return;
        }

        clearPrepareTimeout(session);
        stopTicker(session);
        session.playing = false;
        session.prepared = false;
        session.surfaceReady = false;

        MediaPlayer player = session.player;
        session.player = null;

        MediaDataSource source = session.dataSource;
        session.dataSource = null;

        if (source != null) {
            try {
                source.close();
            } catch (IOException | RuntimeException ignored) {
            }
        }

        if (player != null) {
            try {
                player.setOnPreparedListener(null);
                player.setOnCompletionListener(null);
                player.setOnErrorListener(null);
                player.setOnInfoListener(null);
                player.setOnVideoSizeChangedListener(null);
            } catch (RuntimeException ignored) {
            }

            try {
                player.setSurface(null);
            } catch (RuntimeException ignored) {
            }

            try {
                player.release();
            } catch (RuntimeException ignored) {
            }
        }

        if (session.buffer != null) {
            session.buffer.wipe();
        }
    }

    private void closeInternal(boolean dismissDialog) {
        Navigation closing = navigation;
        navigation = null;
        if (closing != null) closing.closed();
        Session session = currentSession;
        if (session == null) {
            unregisterLifecycle();
            return;
        }

        currentSession = null;
        activeSessionId = 0L;
        session.closed = true;

        unregisterLifecycle();
        stopTicker(session);
        session.playing = false;

        Dialog dialog = session.dialog;
        session.dialog = null;

        if (dialog != null) {
            dialog.setOnDismissListener(null);
            if (dismissDialog && dialog.isShowing()) {
                try {
                    dialog.dismiss();
                } catch (RuntimeException ignored) {
                }
            }
        }

        if (session.imageView != null) {
            session.imageView.setImageDrawable(null);
            session.imageView.setVisibility(View.GONE);
        }

        Bitmap bitmap = session.bitmap;
        session.bitmap = null;
        recycle(bitmap);

        releaseMedia(session);

        if (session.buffer != null) {
            session.buffer.wipe();
        }

        session.titleView = null;
        session.statusView = null;
        session.imageView = null;
        session.audioArt = null;
        session.surfaceView = null;
        session.surfaceHolder = null;
        session.playButton = null;
        session.progressBar = null;
    }

    private void ensureLifecycleRegistered() {
        if (lifecycleRegistered) {
            return;
        }

        Application application = host.getApplication();
        if (application != null) {
            application.registerActivityLifecycleCallbacks(lifecycleCallbacks);
            lifecycleRegistered = true;
        }
    }

    private void unregisterLifecycle() {
        if (!lifecycleRegistered) {
            return;
        }

        lifecycleRegistered = false;
        Application application = host.getApplication();
        if (application != null) {
            application.unregisterActivityLifecycleCallbacks(lifecycleCallbacks);
        }
    }

    private boolean isCurrent(Session session) {
        return session != null
                && currentSession == session
                && activeSessionId == session.id
                && !session.closed;
    }

    private int[] calculateImageTargets() {
        DisplayMetrics metrics = host.getResources().getDisplayMetrics();
        int maxWidth = Math.max(
                dp(160),
                Math.min(2048, metrics.widthPixels - dp(48)));
        int maxHeight = Math.max(
                dp(140),
                Math.min(dp(360), metrics.heightPixels - dp(260)));
        return new int[]{maxWidth, maxHeight};
    }

    private int calculateMediaHeight() {
        DisplayMetrics metrics = host.getResources().getDisplayMetrics();
        return Math.max(
                dp(120),
                Math.min(dp(220), metrics.heightPixels - dp(260)));
    }

    private int dp(int value) {
        return Math.round(value * host.getResources().getDisplayMetrics().density);
    }

    static Bitmap decodeScaledImage(
            java.util.function.Supplier<java.io.InputStream> data,
            int targetWidth,
            int targetHeight) {
        try {
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            BitmapFactory.decodeStream(data.get(), null, bounds);

            int width = bounds.outWidth;
            int height = bounds.outHeight;
            if (width <= 0 || height <= 0) {
                return null;
            }
            if (width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION) {
                return null;
            }
            if ((long) width * (long) height > MAX_SOURCE_PIXELS) {
                return null;
            }

            BitmapFactory.Options options = new BitmapFactory.Options();
            options.inSampleSize = sampleSizeFor(
                    width,
                    height,
                    targetWidth,
                    targetHeight);
            options.inPreferredConfig = Bitmap.Config.ARGB_8888;
            options.inScaled = false;

            Bitmap bitmap = BitmapFactory.decodeStream(data.get(), null, options);
            if (bitmap == null) {
                return null;
            }

            long decodedPixels = (long) bitmap.getWidth() * (long) bitmap.getHeight();
            if (bitmap.getWidth() > MAX_DECODED_DIMENSION
                    || bitmap.getHeight() > MAX_DECODED_DIMENSION
                    || decodedPixels > MAX_DECODED_PIXELS) {
                bitmap.recycle();
                return null;
            }

            return bitmap;
        } catch (RuntimeException | OutOfMemoryError e) {
            return null;
        }
    }

    private static int sampleSizeFor(
            int width,
            int height,
            int targetWidth,
            int targetHeight) {
        int sample = 1;
        while (sample < MAX_SAMPLE_SIZE
                && (width / sample > targetWidth
                || height / sample > targetHeight)) {
            sample <<= 1;
        }
        return sample;
    }

    private static Kind kindOf(String mime) {
        if (mime == null) {
            return Kind.UNKNOWN;
        }

        String normalized = mime.trim().toLowerCase(Locale.ROOT);
        int semicolon = normalized.indexOf(';');
        if (semicolon >= 0) {
            normalized = normalized.substring(0, semicolon).trim();
        }

        if (normalized.startsWith("image/")) {
            return Kind.IMAGE;
        }
        if (normalized.startsWith("audio/")) {
            return Kind.AUDIO;
        }
        if (normalized.startsWith("video/")) {
            return Kind.VIDEO;
        }
        return Kind.UNKNOWN;
    }

    private static String boundedMime(String mime) {
        if (mime == null) {
            return null;
        }

        String trimmed = mime.trim();
        if (trimmed.isEmpty()) {
            return null;
        }

        int limit = Math.min(trimmed.length(), MAX_MIME_DISPLAY);
        StringBuilder result = new StringBuilder(limit + 3);
        for (int i = 0; i < limit; i++) {
            char c = trimmed.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                c = '?';
            }
            result.append(c);
        }
        if (trimmed.length() > limit) {
            result.append("...");
        }
        return result.toString();
    }

    private static String titleFor(Kind kind) {
        switch (kind) {
            case IMAGE:
                return "Photo preview";
            case AUDIO:
                return "Audio preview";
            case VIDEO:
                return "Video preview";
            default:
                return "Preview";
        }
    }

    private static String labelFor(Kind kind) {
        switch (kind) {
            case IMAGE:
                return "Photo";
            case AUDIO:
                return "Audio";
            case VIDEO:
                return "Video";
            default:
                return "File";
        }
    }

    private static String buildMeta(Session session) {
        StringBuilder meta = new StringBuilder();
        if (session.fileName != null) meta.append(session.fileName).append(" | ");
        meta.append(labelFor(session.kind));
        meta.append(" | ").append(formatBytes(session.byteCount));
        if (session.mimeLabel != null && !session.mimeLabel.isEmpty()) {
            meta.append(" | ").append(session.mimeLabel);
        }
        return meta.toString();
    }

    private static String formatBytes(long count) {
        if (count < 1024) {
            return count + " B";
        }

        double kilobytes = count / 1024.0;
        if (kilobytes < 1024.0) {
            return String.format(Locale.US, "%.1f KB", kilobytes);
        }

        double megabytes = kilobytes / 1024.0;
        return String.format(Locale.US, "%.1f MB", megabytes);
    }

    private static void wipeAttachment(Vault.Attachment data) {
        if (data != null) {
            data.close();
        }
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static void recycle(Bitmap bitmap) {
        if (bitmap != null && !bitmap.isRecycled()) {
            bitmap.recycle();
        }
    }

    private enum Kind {
        IMAGE,
        AUDIO,
        VIDEO,
        UNKNOWN
    }

    private static final class Theme {
        final int background;
        final int text;
        final int secondary;
        final int accent;
        final int onAccent;
        final int error;
        final int controlSurface;

        private Theme(
                int background,
                int text,
                int secondary,
                int accent,
                int onAccent,
                int error,
                int controlSurface) {
            this.background = background;
            this.text = text;
            this.secondary = secondary;
            this.accent = accent;
            this.onAccent = onAccent;
            this.error = error;
            this.controlSurface = controlSurface;
        }

        static Theme from(Activity host) {
            Configuration configuration = host.getResources().getConfiguration();
            int mode = configuration.uiMode & Configuration.UI_MODE_NIGHT_MASK;
            boolean night = mode == Configuration.UI_MODE_NIGHT_YES;

            if (night) {
                return new Theme(
                        0xFF1B1B1F,
                        0xFFF2F2F7,
                        0xFFB8B8C0,
                        0xFFA8C7FA,
                        0xFF061A33,
                        0xFFFFB4AB,
                        0xFF2A2A31);
            }

            return new Theme(
                    0xFFFDFDFD,
                    0xFF1B1B1F,
                    0xFF5F6368,
                    0xFF0B57D0,
                    0xFFFFFFFF,
                    0xFFB3261E,
                    0xFFE8F0FE);
        }
    }

    private static final class Bytes {
        final Object lock = new Object();
        private final long length;
        final MediaDataSource stream;
        byte[] data;
        boolean closed;

        Bytes(Vault.Attachment attachment) {
            this.data = attachment.bytes;
            this.length = attachment.size;
            this.stream = attachment.stream;
        }

        java.io.InputStream imageInput() {
            if (stream == null) return new java.io.ByteArrayInputStream(data);
            return new java.io.InputStream() {
                private long position;
                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    return read(one, 0, 1) == -1 ? -1 : one[0] & 255;
                }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    int read = stream.readAt(position, b, off, len);
                    if (read > 0) position += read;
                    return read;
                }
            };
        }

        long length() {
            return length;
        }

        void wipe() {
            synchronized (lock) {
                wipeLocked();
            }
        }

        void wipeLocked() {
            if (closed) return;
            closed = true;
            if (stream != null) {
                try { stream.close(); } catch (IOException | RuntimeException ignored) {}
            }
            if (data != null) {
                Arrays.fill(data, (byte) 0);
                data = null;
            }
        }
    }

    private static final class InMemoryDataSource extends MediaDataSource {
        private final Bytes buffer;
        private final long size;
        private boolean closed;

        InMemoryDataSource(Bytes buffer) {
            this.buffer = buffer;
            this.size = buffer.length();
        }

        @Override
        public int readAt(long position, byte[] target, int offset, int count)
                throws IOException {
            if (target == null
                    || offset < 0
                    || count < 0
                    || offset > target.length - count) {
                return -1;
            }

            if (count == 0) {
                return 0;
            }

            synchronized (buffer.lock) {
                if (closed || buffer.closed || buffer.data == null) {
                    return -1;
                }
                if (position < 0L || position >= size) {
                    return -1;
                }

                int available = (int) Math.min((long) count, size - position);
                if (available <= 0) {
                    return -1;
                }

                System.arraycopy(buffer.data, (int) position, target, offset, available);
                return available;
            }
        }

        @Override
        public long getSize() {
            return size;
        }

        @Override
        public void close() {
            synchronized (buffer.lock) {
                closed = true;
            }
        }
    }

    private static final class Session {
        final long id;
        final Kind kind;
        final String mimeLabel;
        final String fileName;
        final long byteCount;
        final Bytes buffer;
        final Theme theme;
        final int maxImageW;
        final int maxImageH;

        volatile boolean closed;

        Dialog dialog;
        TextView titleView;
        TextView statusView;
        ImageView imageView;
        SurfaceView surfaceView;
        SurfaceHolder surfaceHolder;
        TextView audioArt;
        Button playButton;
        ProgressBar progressBar;
        Bitmap bitmap;
        MediaPlayer player;
        MediaDataSource dataSource;
        boolean prepared;
        boolean playing;
        boolean surfaceReady;
        boolean unavailable;
        Runnable ticker;
        Runnable prepareTimeout;

        Session(
                long id,
                Kind kind,
                String mimeLabel,
                String fileName,
                long byteCount,
                Bytes buffer,
                Theme theme,
                int maxImageW,
                int maxImageH) {
            this.id = id;
            this.kind = kind;
            this.mimeLabel = mimeLabel;
            this.fileName = fileName;
            this.byteCount = byteCount;
            this.buffer = buffer;
            this.theme = theme;
            this.maxImageW = maxImageW;
            this.maxImageH = maxImageH;
        }
    }
}
