package org.signalarchiver.viewer;

import android.graphics.Matrix;
import android.graphics.SurfaceTexture;
import android.media.AudioAttributes;
import android.media.MediaPlayer;
import android.os.Handler;
import android.os.Looper;
import android.view.Surface;
import android.view.TextureView;
import java.util.concurrent.Callable;
import java.util.concurrent.Executor;
import org.signalarchiver.viewer.store.Vault;

/** One inline player per thread. All view and player state transitions occur on the main thread. */
final class InlinePlayback {
    enum State { IDLE, LOADING, PLAYING, PAUSED, UNAVAILABLE }

    interface Target {
        boolean visible();
        boolean video();
        TextureView createVideoView();
        void removeVideoView(TextureView view);
        void videoFrameVisible();
        void update(State state, int position, int duration);
    }

    private static final long TIMEOUT_MS = 12_000;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Executor vaultWorker;
    private Session active;

    InlinePlayback(Executor vaultWorker) { this.vaultWorker = vaultWorker; }

    boolean owns(Target target) { return active != null && active.target == target; }

    void toggle(Target target, Callable<Vault.Attachment> open) {
        if (!target.visible()) return;
        if (owns(target)) {
            Session s = active;
            if (!s.ready) return;
            try {
                if (s.player.isPlaying()) {
                    s.player.pause();
                    s.publish(State.PAUSED);
                } else {
                    s.player.start();
                    s.publish(State.PLAYING);
                }
            } catch (RuntimeException e) { stop(State.UNAVAILABLE); }
            return;
        }
        stop(State.IDLE);
        Session s = new Session(target);
        active = s;
        target.update(State.LOADING, 0, 0);
        main.postDelayed(s.timeout, TIMEOUT_MS);
        try {
            vaultWorker.execute(() -> {
                VaultMediaInput input = null;
                if (!s.closed) {
                    try {
                        var attachment = open.call();
                        if (attachment != null) input = new VaultMediaInput(attachment, () -> s.closed);
                    } catch (Exception ignored) {}
                }
                VaultMediaInput result = input;
                main.post(() -> accept(s, result));
            });
        } catch (RuntimeException e) { stop(State.UNAVAILABLE); }
    }

    void seek(Target target, int position) {
        if (!owns(target) || !active.ready) return;
        try { active.player.seekTo(position); }
        catch (RuntimeException e) { stop(State.UNAVAILABLE); }
    }

    private void accept(Session s, VaultMediaInput input) {
        if (active != s) {
            if (input != null) input.close();
            return;
        }
        s.input = input;
        if (!s.target.visible() || input == null) {
            stop(input == null ? State.UNAVAILABLE : State.IDLE);
            return;
        }
        try {
            if (s.target.video()) {
                s.texture = s.target.createVideoView();
                s.texture.setSurfaceTextureListener(s);
                if (s.texture.isAvailable()) s.onSurfaceTextureAvailable(s.texture.getSurfaceTexture(),
                        s.texture.getWidth(), s.texture.getHeight());
            } else prepare(s);
        } catch (RuntimeException e) { if (active == s) stop(State.UNAVAILABLE); }
    }

    private void prepare(Session s) {
        if (active != s || s.player != null) return;
        try {
            MediaPlayer player = new MediaPlayer();
            s.player = player;
            player.setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(s.target.video() ? AudioAttributes.CONTENT_TYPE_MOVIE : AudioAttributes.CONTENT_TYPE_MUSIC)
                    .build());
            player.setDataSource(s.input);
            if (s.surface != null) player.setSurface(s.surface);
            player.setOnVideoSizeChangedListener((p, width, height) -> {
                if (active == s && s.texture != null) fit(s.texture, width, height);
            });
            player.setOnPreparedListener(p -> {
                if (active != s) return;
                if (!s.target.visible()) { stop(State.IDLE); return; }
                main.removeCallbacks(s.timeout);
                try {
                    s.ready = true;
                    p.start();
                    s.publish(State.PLAYING);
                    main.postDelayed(s.tick, 200);
                } catch (RuntimeException e) { stop(State.UNAVAILABLE); }
            });
            player.setOnCompletionListener(p -> { if (active == s) stop(State.IDLE); });
            player.setOnErrorListener((p, what, extra) -> {
                if (active == s) stop(State.UNAVAILABLE);
                return true;
            });
            player.prepareAsync();
        } catch (Exception e) { stop(State.UNAVAILABLE); }
    }

    private static void fit(TextureView texture, int width, int height) {
        int w = texture.getWidth(), h = texture.getHeight();
        if (width <= 0 || height <= 0 || w <= 0 || h <= 0) return;
        float scale = Math.min((float) w / width, (float) h / height);
        Matrix matrix = new Matrix();
        matrix.setScale(width * scale / w, height * scale / h, w / 2f, h / 2f);
        texture.setTransform(matrix);
    }

    void stopIfHidden() {
        if (active != null && !active.target.visible()) stop(State.IDLE);
    }

    void stop(State state) {
        Session s = active;
        if (s == null) return;
        active = null;
        s.closed = true;
        main.removeCallbacks(s.tick);
        main.removeCallbacks(s.timeout);
        if (s.player != null) {
            try { s.player.release(); } catch (RuntimeException ignored) {}
            s.player = null;
        }
        if (s.input != null) s.input.close();
        if (s.surface != null) s.surface.release();
        if (s.texture != null) {
            s.texture.setSurfaceTextureListener(null);
            s.target.removeVideoView(s.texture);
        }
        s.target.update(state, 0, 0);
    }

    private final class Session implements TextureView.SurfaceTextureListener {
        final Target target;
        volatile boolean closed;
        boolean ready;
        VaultMediaInput input;
        MediaPlayer player;
        TextureView texture;
        Surface surface;

        final Runnable timeout = () -> { if (active == this) stop(State.UNAVAILABLE); };
        final Runnable tick = new Runnable() {
            @Override public void run() {
                if (active != Session.this) return;
                if (!target.visible()) { stop(State.IDLE); return; }
                try {
                    publish(player.isPlaying() ? State.PLAYING : State.PAUSED);
                    main.postDelayed(this, 250);
                } catch (RuntimeException e) { stop(State.UNAVAILABLE); }
            }
        };

        Session(Target target) { this.target = target; }

        void publish(State state) {
            target.update(state, player.getCurrentPosition(), player.getDuration());
        }

        @Override public void onSurfaceTextureAvailable(SurfaceTexture surfaceTexture, int width, int height) {
            if (active != this || surface != null || surfaceTexture == null) return;
            surface = new Surface(surfaceTexture);
            prepare(this);
        }

        @Override public void onSurfaceTextureSizeChanged(SurfaceTexture surfaceTexture, int width, int height) {
            if (active == this && ready) fit(texture, player.getVideoWidth(), player.getVideoHeight());
        }

        @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture surfaceTexture) {
            // Unlink the view after Android finishes the current surface callback.
            main.post(() -> { if (active == this) stop(State.IDLE); });
            return true;
        }

        @Override public void onSurfaceTextureUpdated(SurfaceTexture surfaceTexture) {
            if (active == this && ready) target.videoFrameVisible();
        }
    }
}
