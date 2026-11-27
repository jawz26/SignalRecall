package org.signalarchiver.viewer;

import android.content.Context;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;

/** Surface and action colors shared by the local archive screens. */
record ArchiveTheme(int background, int surface, int raised, int outline, int text, int muted,
                    int accent, int onAccent, int outgoing, int onOutgoing) {
    static ArchiveTheme from(Context context) {
        boolean dark = (context.getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        if (dark) {
            return new ArchiveTheme(0xFF111F23, 0xFF192E33, 0xFF244148, 0xFF41636A, 0xFFF0F7F3,
                    0xFFBCD1CE, 0xFFA2DACA, 0xFF173633, 0xFF385A55, 0xFFF5FFF9);
        }
        return new ArchiveTheme(0xFFF6F3EC, 0xFFFFFCF6, 0xFFDDE9E0, 0xFFBCD0C4, 0xFF132B35,
                0xFF435B60, 0xFF166E68, 0xFFFFFFFF, 0xFFC5E4D6, 0xFF132B35);
    }

    static int dp(Context context, int value) {
        return Math.round(context.getResources().getDisplayMetrics().density * value);
    }

    GradientDrawable panel(Context context, int fill, int radius, boolean border) {
        var shape = new GradientDrawable();
        shape.setColor(fill);
        shape.setCornerRadius(dp(context, radius));
        if (border) shape.setStroke(dp(context, 1), outline);
        return shape;
    }

    RippleDrawable action(Context context, int fill, int radius, boolean border) {
        int pressed = (accent & 0x00FFFFFF) | 0x24000000;
        return new RippleDrawable(ColorStateList.valueOf(pressed), panel(context, fill, radius, border), null);
    }
}
