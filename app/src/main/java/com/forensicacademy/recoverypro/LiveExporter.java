package com.forensicacademy.recoverypro;

import android.content.Context;
import android.os.Build;

import org.json.JSONObject;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;

/**
 * Streams every finding to FA_Recovery/Live/findings.jsonl while the scan runs and keeps
 * FA_Recovery/Live/status.json up to date, so the PC tool (USB / ADB) can show results automatically.
 */
final class LiveExporter {
    private LiveExporter() {}

    private static BufferedWriter w;
    private static File dir;
    private static long session;
    private static int findings;
    private static long scanned;
    private static boolean deep;
    private static int recDone, recTotal;
    private static String state = "idle";

    static synchronized void begin(Context ctx, boolean deepMode) {
        close();
        try {
            dir = new File(Recoverer.outputRoot(ctx), "Live");
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
            session = System.currentTimeMillis();
            findings = 0;
            scanned = 0;
            recDone = recTotal = 0;
            deep = deepMode;
            w = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(new File(dir, "findings.jsonl"), false), StandardCharsets.UTF_8));
            state = "scanning";
            writeStatus();
        } catch (Throwable t) {
            w = null;
        }
    }

    static synchronized void add(RecoveredItem it) {
        if (w == null) return;
        try {
            JSONObject o = new JSONObject();
            o.put("cat", it.category.label);
            o.put("name", it.name);
            o.put("path", it.path == null ? "" : it.path);
            o.put("text", it.recordText == null ? "" : (it.recordText.length() > 500 ? it.recordText.substring(0, 500) : it.recordText));
            o.put("size", it.size);
            o.put("modified", it.modified);
            o.put("source", it.source == null ? "" : it.source);
            o.put("detail", it.detail == null ? "" : it.detail);
            o.put("conf", it.confidence);
            o.put("carved", it.isCarved());
            w.write(o.toString());
            w.newLine();
            findings++;
            if (findings % 20 == 0) {
                w.flush();
                writeStatus();
            }
        } catch (Throwable ignored) {
        }
    }

    static synchronized void scanFinished(long filesScanned) {
        scanned = filesScanned;
        close();
        state = "scan_done";
        writeStatus();
    }

    static synchronized void state(String s) {
        state = s;
        writeStatus();
    }

    static synchronized void progress(int done, int total) {
        recDone = done;
        recTotal = total;
        if (done % 10 == 0) writeStatus();
    }

    static synchronized void close() {
        try {
            if (w != null) {
                w.flush();
                w.close();
            }
        } catch (Throwable ignored) {
        }
        w = null;
    }

    private static void writeStatus() {
        if (dir == null) return;
        try {
            JSONObject o = new JSONObject();
            o.put("state", state);
            o.put("session", session);
            o.put("findings", findings);
            o.put("scanned", scanned);
            o.put("deep", deep);
            o.put("rec_done", recDone);
            o.put("rec_total", recTotal);
            o.put("device", Build.MANUFACTURER + " " + Build.MODEL);
            o.put("android", Build.VERSION.RELEASE);
            o.put("tool", Const.TOOL + " " + Const.VERSION);
            o.put("updated", System.currentTimeMillis());
            try (FileOutputStream os = new FileOutputStream(new File(dir, "status.json"), false)) {
                os.write(o.toString().getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable ignored) {
        }
    }
}
