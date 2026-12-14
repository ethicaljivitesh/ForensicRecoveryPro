package com.forensicacademy.recoverypro;

import android.animation.ObjectAnimator;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.animation.DecelerateInterpolator;
import android.widget.ProgressBar;
import android.widget.TextView;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

public class SplashActivity extends BaseActivity {
    private final Handler h = new Handler(Looper.getMainLooper());
    private final String[] steps = {
            "Initializing secure environment…",
            "Verifying application integrity…",
            "Checking debugger / hooking frameworks…",
            "Loading forensic engine…",
            "Ready"};

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_splash);
        View logo = findViewById(R.id.logo);
        TextView status = findViewById(R.id.status);
        ProgressBar pb = findViewById(R.id.progress);

        logo.setAlpha(0f);
        logo.setScaleX(0.6f);
        logo.setScaleY(0.6f);
        logo.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(900).setInterpolator(new DecelerateInterpolator()).start();
        for (int id : new int[]{R.id.appName, R.id.tagline}) {
            View v = findViewById(id);
            v.setAlpha(0f);
            v.animate().alpha(1f).setStartDelay(500).setDuration(700).start();
        }
        ObjectAnimator.ofInt(pb, "progress", 0, 100).setDuration(2700).start();
        for (int i = 0; i < steps.length; i++) {
            final String s = steps[i];
            h.postDelayed(() -> status.setText(s), i * 600L);
        }

        // Security self-check runs in parallel with the animation.
        new Thread(() -> Session.status = SecurityGuard.check(getApplicationContext()), "fa-guard").start();
        h.postDelayed(this::proceed, 2900);
    }

    private void proceed() {
        if (isFinishing()) return;
        if (Session.status == null) {
            h.postDelayed(this::proceed, 200);
            return;
        }
        if (Session.status.hostile()) {
            new MaterialAlertDialogBuilder(this)
                    .setTitle("Security violation")
                    .setMessage("A debugger, hooking framework or modified build was detected.\n\n" + Session.status.summary()
                            + "\n\nThe application will close to protect evidence integrity.")
                    .setCancelable(false)
                    .setPositiveButton("Exit", (d, w) -> finishAffinity())
                    .show();
            return;
        }
        startActivity(new Intent(this, MainActivity.class));
        finish();
    }

    @Override
    protected void onDestroy() {
        h.removeCallbacksAndMessages(null);
        super.onDestroy();
    }
}
