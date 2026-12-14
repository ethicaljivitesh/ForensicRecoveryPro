package com.forensicacademy.recoverypro;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class ResultsActivity extends BaseActivity {
    private final Handler ui = new Handler(Looper.getMainLooper());
    private List<RecoveredItem> all = new ArrayList<>();
    private ResultAdapter adapter;
    private TextView tvSummary, tvEmpty;
    private MaterialButton btnRecover, btnSelectAll;
    private Category filter;            // null = all
    private String query = "";

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_results);
        tvSummary = findViewById(R.id.tvSummary);
        tvEmpty = findViewById(R.id.tvEmpty);
        btnRecover = findViewById(R.id.btnRecover);
        btnSelectAll = findViewById(R.id.btnSelectAll);

        all = ScanRepository.get().snapshot();
        Collections.sort(all, (a, c) -> c.confidence != a.confidence ? c.confidence - a.confidence : Long.compare(c.modified, a.modified));

        List<String> notes = ScanRepository.get().notes();
        TextView tvNotes = findViewById(R.id.tvNotes);
        if (notes.isEmpty()) tvNotes.setVisibility(View.GONE);
        else tvNotes.setText("\u26A0 " + String.join("\n\u26A0 ", notes));

        adapter = new ResultAdapter(new ResultAdapter.Listener() {
            @Override
            public void onToggle() {
                updateSummary();
            }

            @Override
            public void onDetail(RecoveredItem it) {
                showText(it.name, detail(it));
            }
        });
        RecyclerView rv = findViewById(R.id.rv);
        rv.setLayoutManager(new LinearLayoutManager(this));
        rv.setAdapter(adapter);
        rv.setHasFixedSize(true);

        buildChips();
        ((EditText) findViewById(R.id.etSearch)).addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int c, int d) { }
            @Override public void onTextChanged(CharSequence s, int a, int c, int d) { }
            @Override
            public void afterTextChanged(Editable e) {
                query = e.toString().trim().toLowerCase(Locale.ROOT);
                applyFilter();
            }
        });

        btnSelectAll.setOnClickListener(v -> {
            List<RecoveredItem> vis = visible();
            boolean allSel = !vis.isEmpty();
            for (RecoveredItem it : vis) if (!it.selected) { allSel = false; break; }
            for (RecoveredItem it : vis) it.selected = !allSel;
            adapter.notifyDataSetChanged();
            updateSummary();
        });
        btnRecover.setOnClickListener(v -> confirmRecover());
        findViewById(R.id.btnReport).setOnClickListener(v -> reportDialog());
        applyFilter();
    }

    private void buildChips() {
        ChipGroup g = findViewById(R.id.chips);
        Map<Category, Integer> counts = ScanRepository.get().counts();
        addChip(g, "All (" + all.size() + ")", null, true);
        for (Category c : Category.values()) {
            Integer n = counts.get(c);
            if (n != null && n > 0) addChip(g, c.icon + " " + c.label + " (" + n + ")", c, false);
        }
    }

    private void addChip(ChipGroup g, String text, Category cat, boolean checked) {
        Chip chip = new Chip(this);
        chip.setId(View.generateViewId());
        chip.setText(text);
        chip.setCheckable(true);
        chip.setOnClickListener(v -> {
            filter = cat;
            applyFilter();
        });
        g.addView(chip);
        if (checked) g.check(chip.getId());
    }

    private List<RecoveredItem> visible() {
        List<RecoveredItem> out = new ArrayList<>();
        for (RecoveredItem it : all) {
            if (filter != null && it.category != filter) continue;
            if (!query.isEmpty()) {
                String hay = (it.name + " " + it.path + " " + it.recordText + " " + it.source).toLowerCase(Locale.ROOT);
                if (!hay.contains(query)) continue;
            }
            out.add(it);
        }
        return out;
    }

    private void applyFilter() {
        List<RecoveredItem> v = visible();
        adapter.setData(v);
        tvEmpty.setVisibility(v.isEmpty() ? View.VISIBLE : View.GONE);
        if (all.isEmpty()) tvEmpty.setText("Nothing was found.\n\nTry Deep Scan, grant All-files / SMS / Contacts permissions, and check the notes above.");
        updateSummary();
    }

    private int selectedCount() {
        int n = 0;
        for (RecoveredItem it : all) if (it.selected) n++;
        return n;
    }

    private void updateSummary() {
        ScanRepository r = ScanRepository.get();
        tvSummary.setText((r.deep ? "Deep" : "Basic") + " scan  •  " + r.scanned + " files examined  •  " + all.size()
                + " findings  •  " + selectedCount() + " selected");
        btnRecover.setText("RECOVER (" + selectedCount() + ")");
    }

    private String detail(RecoveredItem it) {
        StringBuilder sb = new StringBuilder();
        sb.append("Category : ").append(it.category.label).append('\n');
        if (it.path != null) sb.append("Path     : ").append(it.path).append('\n');
        if (!it.isRecord()) sb.append("Size     : ").append(Fmt.size(it.size)).append('\n');
        if (it.modified > 0) sb.append("Date     : ").append(Fmt.date(it.modified)).append('\n');
        if (it.isCarved()) sb.append("Carved   : offset 0x").append(Long.toHexString(it.carveOffset)).append(", ").append(it.carveLength).append(" bytes\n");
        sb.append("Method   : ").append(it.source).append('\n');
        sb.append("Confidence: ").append(it.confidence).append("%\n");
        if (it.detail != null) sb.append("Remark   : ").append(it.detail).append('\n');
        if (it.recordText != null) sb.append("\nContent:\n").append(it.recordText).append('\n');
        return sb.toString();
    }

    // ------------------------------------------------------------------ recover
    private void confirmRecover() {
        final List<RecoveredItem> sel = new ArrayList<>();
        for (RecoveredItem it : all) if (it.selected) sel.add(it);
        if (sel.isEmpty()) {
            Toast.makeText(this, "Tap items to select them first", Toast.LENGTH_SHORT).show();
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Recover " + sel.size() + " item(s)?")
                .setMessage("Files are copied / carved into:\n" + Recoverer.outputRoot(this).getAbsolutePath()
                        + "\n\nMessages, contacts and call logs are exported as CSV / VCF. Every file gets a SHA-256 hash in a chain-of-custody log. Originals are never modified.")
                .setPositiveButton("Recover", (d, w) -> runRecover(sel))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void runRecover(List<RecoveredItem> sel) {
        TextView tv = new TextView(this);
        tv.setPadding(dp(24), dp(16), dp(24), dp(8));
        tv.setTextColor(getColor(R.color.text));
        tv.setText("Starting…");
        androidx.appcompat.app.AlertDialog dlg = new MaterialAlertDialogBuilder(this)
                .setTitle("Recovering…").setView(tv).setCancelable(false).show();
        new Thread(() -> {
            Recoverer.Result res = Recoverer.recover(getApplicationContext(), sel,
                    (done, total, name) -> ui.post(() -> tv.setText((done + 1) + " / " + total + "\n" + name)));
            ui.post(() -> {
                dlg.dismiss();
                if (isDestroyed()) return;
                new MaterialAlertDialogBuilder(this)
                        .setTitle("Recovery finished")
                        .setMessage("Recovered: " + res.ok + "\nFailed: " + res.failed + "\n\nSaved to:\n" + res.dir.getAbsolutePath()
                                + "\n\nA SHA-256 chain-of-custody log (custody_log.txt) was written there.")
                        .setPositiveButton("OK", null)
                        .setNeutralButton("View log", (d, w) -> showText("Chain of custody", res.log.toString()))
                        .show();
            });
        }, "fa-recover").start();
    }

    // ------------------------------------------------------------------ report
    private void reportDialog() {
        if (all.isEmpty()) {
            Toast.makeText(this, "No findings to report", Toast.LENGTH_SHORT).show();
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Export report")
                .setItems(new String[]{"HTML report (readable anywhere)", "Encrypted report .fae (opens only inside this app)"}, (d, which) -> {
                    final boolean enc = which == 1;
                    new Thread(() -> {
                        String msg;
                        try {
                            File dir = new File(Recoverer.outputRoot(getApplicationContext()), "Reports");
                            //noinspection ResultOfMethodCallIgnored
                            dir.mkdirs();
                            File f = enc ? ReportExporter.encrypted(getApplicationContext(), all, dir)
                                    : ReportExporter.html(getApplicationContext(), all, dir);
                            msg = "Saved: " + f.getAbsolutePath();
                        } catch (Throwable t) {
                            msg = "Report failed: " + t.getClass().getSimpleName();
                        }
                        final String m = msg;
                        ui.post(() -> Toast.makeText(this, m, Toast.LENGTH_LONG).show());
                    }, "fa-report").start();
                })
                .show();
    }
}
