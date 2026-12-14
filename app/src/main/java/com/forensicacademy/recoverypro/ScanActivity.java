package com.forensicacademy.recoverypro;

import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.TextView;

import androidx.activity.OnBackPressedCallback;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.Map;

public class ScanActivity extends BaseActivity {
    private TextView tvStage, tvCounts, tvCats, tvCurrent;
    private ScanEngine engine;
    private volatile boolean finished;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_scan);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        tvStage = findViewById(R.id.tvStage);
        tvCounts = findViewById(R.id.tvCounts);
        tvCats = findViewById(R.id.tvCats);
        tvCurrent = findViewById(R.id.tvCurrent);
        ((TextView) findViewById(R.id.tvMode)).setText(Session.deep ? "Deep Scan in progress" : "Basic Scan in progress");
        tvStage.setText("Starting…");

        engine = new ScanEngine(this, Session.deep, Session.enabled, new ScanEngine.Listener() {
            @Override
            public void onProgress(String stage, String current, long scanned, int found) {
                runOnUiThread(() -> update(stage, current, scanned, found));
            }

            @Override
            public void onDone(boolean cancelled) {
                finished = true;
                runOnUiThread(() -> {
                    if (isDestroyed()) return;
                    startActivity(new Intent(ScanActivity.this, ResultsActivity.class));
                    finish();
                });
            }
        });
        Session.engine = engine;
        new Thread(engine, "fa-scan").start();

        findViewById(R.id.btnCancel).setOnClickListener(v -> {
            tvStage.setText("Stopping…");
            engine.cancel();
        });
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                new MaterialAlertDialogBuilder(ScanActivity.this)
                        .setTitle("Stop scan?")
                        .setMessage("Results found so far will be shown.")
                        .setPositiveButton("Stop & show results", (d, w) -> engine.cancel())
                        .setNegativeButton("Keep scanning", null)
                        .show();
            }
        });
    }

    private void update(String stage, String current, long scanned, int found) {
        tvStage.setText(stage);
        tvCounts.setText(scanned + " files examined   •   " + found + " findings");
        tvCurrent.setText(current);
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<Category, Integer> e : ScanRepository.get().counts().entrySet())
            sb.append(e.getKey().icon).append(' ').append(e.getKey().label).append(": ").append(e.getValue()).append("     ");
        tvCats.setText(sb.toString().trim());
    }

    @Override
    protected void onDestroy() {
        if (!finished && engine != null) engine.cancel();
        super.onDestroy();
    }
}
