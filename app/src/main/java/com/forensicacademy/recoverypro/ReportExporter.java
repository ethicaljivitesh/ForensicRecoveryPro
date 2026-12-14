package com.forensicacademy.recoverypro;

import android.content.Context;
import android.os.Build;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

public final class ReportExporter {
    private ReportExporter() {}

    private static String header(Context ctx, List<RecoveredItem> items) {
        ScanRepository r = ScanRepository.get();
        StringBuilder sb = new StringBuilder();
        sb.append(Const.TOOL).append(" - FORENSIC SCAN REPORT\n").append(Const.TEAM).append("\n");
        sb.append("Generated : ").append(Fmt.date(System.currentTimeMillis())).append('\n');
        sb.append("Device    : ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL).append(" | Android ")
                .append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        sb.append("Scan mode : ").append(r.deep ? "DEEP" : "BASIC").append(" | files examined: ").append(r.scanned)
                .append(" | duration: ").append(r.finished > 0 ? (r.finished - r.started) / 1000 : 0).append(" s\n");
        Map<Category, Integer> m = new EnumMap<>(Category.class);
        for (RecoveredItem it : items) m.merge(it.category, 1, Integer::sum);
        sb.append("Findings  : ").append(items.size()).append("  (");
        for (Map.Entry<Category, Integer> e : m.entrySet()) sb.append(e.getKey().label).append(' ').append(e.getValue()).append("; ");
        sb.append(")\n");
        for (String n : r.notes()) sb.append("Note      : ").append(n).append('\n');
        return sb.toString();
    }

    public static String text(Context ctx, List<RecoveredItem> items) {
        StringBuilder sb = new StringBuilder(header(ctx, items)).append("\n");
        int n = 0;
        for (RecoveredItem it : items) {
            sb.append(++n).append(". [").append(it.category.label).append("] ").append(it.name).append('\n');
            if (it.path != null) sb.append("   Path      : ").append(it.path).append('\n');
            if (!it.isRecord()) sb.append("   Size      : ").append(Fmt.size(it.size)).append('\n');
            if (it.modified > 0) sb.append("   Date      : ").append(Fmt.date(it.modified)).append('\n');
            sb.append("   Technique : ").append(it.source).append("  (confidence ").append(it.confidence).append("%)\n");
            if (it.detail != null) sb.append("   Remark    : ").append(it.detail).append('\n');
            if (it.recordText != null) sb.append("   Content   : ").append(Fmt.cut(it.recordText, 400)).append('\n');
            sb.append('\n');
        }
        return sb.toString();
    }

    public static File html(Context ctx, List<RecoveredItem> items, File dir) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>")
                .append("<title>Forensic Scan Report</title><style>body{font-family:sans-serif;background:#0b1220;color:#e8eef9;margin:16px}")
                .append("h1{color:#00e5a8}table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #2a3a5e;padding:6px;vertical-align:top}")
                .append("th{background:#131d33;color:#00e5a8}pre{white-space:pre-wrap;color:#8a97b5}</style></head><body>");
        sb.append("<h1>").append(Fmt.html(Const.TOOL)).append(" - Forensic Scan Report</h1><pre>")
                .append(Fmt.html(header(ctx, items))).append("</pre><table><tr><th>#</th><th>Category</th><th>Name</th><th>Path</th><th>Size</th><th>Date</th><th>Technique</th><th>%</th><th>Content / remark</th></tr>");
        int n = 0;
        for (RecoveredItem it : items) {
            sb.append("<tr><td>").append(++n).append("</td><td>").append(Fmt.html(it.category.label)).append("</td><td>")
                    .append(Fmt.html(it.name)).append("</td><td>").append(Fmt.html(it.path)).append("</td><td>")
                    .append(it.isRecord() ? "" : Fmt.size(it.size)).append("</td><td>").append(Fmt.date(it.modified)).append("</td><td>")
                    .append(Fmt.html(it.source)).append("</td><td>").append(it.confidence).append("</td><td>")
                    .append(Fmt.html(Fmt.cut(it.recordText, 400))).append(it.detail != null ? "<br><i>" + Fmt.html(it.detail) + "</i>" : "").append("</td></tr>");
        }
        sb.append("</table><p>").append(Fmt.html(Const.TEAM)).append("</p></body></html>");
        File f = new File(dir, "FA_Report_" + Fmt.stamp() + ".html");
        Recoverer.write(f, sb.toString().getBytes(StandardCharsets.UTF_8));
        return f;
    }

    public static File encrypted(Context ctx, List<RecoveredItem> items, File dir) throws Exception {
        byte[] enc = CryptoVault.encrypt(text(ctx, items).getBytes(StandardCharsets.UTF_8));
        File f = new File(dir, "FA_Report_" + Fmt.stamp() + ".fae");
        Recoverer.write(f, enc);
        return f;
    }
}
