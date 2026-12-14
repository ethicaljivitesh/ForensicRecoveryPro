package com.forensicacademy.recoverypro;

import android.content.Context;
import android.os.Build;
import android.os.Environment;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Copies / carves selected evidence out, hashes every output file (SHA-256) and writes a chain-of-custody log. */
public final class Recoverer {
    private Recoverer() {}

    public interface Progress {
        void on(int done, int total, String name);
    }

    public static final class Result {
        public int ok, failed;
        public File dir;
        public final StringBuilder log = new StringBuilder();
    }

    public static File outputRoot(Context ctx) {
        File pub = new File(Environment.getExternalStorageDirectory(), Const.OUT_DIR);
        try {
            if ((pub.isDirectory() || pub.mkdirs()) && pub.canWrite()) return pub;
        } catch (Throwable ignored) {
        }
        File priv = ctx.getExternalFilesDir(null);
        File f = new File(priv != null ? priv : ctx.getFilesDir(), Const.OUT_DIR);
        //noinspection ResultOfMethodCallIgnored
        f.mkdirs();
        return f;
    }

    public static Result recover(Context ctx, List<RecoveredItem> sel, Progress pr) {
        Result r = new Result();
        File dir = new File(outputRoot(ctx), "Recovery_" + Fmt.stamp());
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        r.dir = dir;
        r.log.append("FORENSIC RECOVERY PRO - CHAIN OF CUSTODY LOG\n");
        r.log.append("Tool: ").append(Const.TOOL).append(' ').append(Const.VERSION).append("  by ").append(Const.TEAM).append('\n');
        r.log.append("Device: ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL)
                .append(" | Android ").append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        r.log.append("Started: ").append(Fmt.date(System.currentTimeMillis())).append("\nOutput: ").append(dir.getAbsolutePath()).append("\n\n");

        List<RecoveredItem> records = new ArrayList<>();
        List<RecoveredItem> files = new ArrayList<>();
        for (RecoveredItem it : sel) (it.isRecord() ? records : files).add(it);

        int total = files.size() + (records.isEmpty() ? 0 : 1);
        int done = 0;
        for (RecoveredItem it : files) {
            if (pr != null) pr.on(done, total, it.name);
            try {
                File catDir = new File(dir, it.category.label.replaceAll("[^A-Za-z0-9]+", "_"));
                //noinspection ResultOfMethodCallIgnored
                catDir.mkdirs();
                String nm = Fmt.safeName(it.name);
                if (it.isCarved() && FileSignature.extOf(nm).isEmpty()) nm += ".bin";
                File out = unique(catDir, nm);
                copyOne(ctx, it, out);
                String sha = sha256(out);
                r.ok++;
                r.log.append("RECOVERED | ").append(out.getName()).append(" | ").append(out.length()).append(" B | SHA-256 ")
                        .append(sha).append(" | ").append(it.source).append(" | origin ").append(it.path).append('\n');
            } catch (Throwable t) {
                r.failed++;
                r.log.append("FAILED    | ").append(it.name).append(" | ").append(t.getClass().getSimpleName()).append(": ")
                        .append(t.getMessage()).append('\n');
            }
            done++;
        }
        if (!records.isEmpty()) {
            if (pr != null) pr.on(done, total, "Exporting messages / contacts / calls");
            try {
                exportRecords(dir, records, r);
            } catch (Throwable t) {
                r.failed++;
                r.log.append("FAILED    | record export | ").append(t.getMessage()).append('\n');
            }
        }
        r.log.append("\nFinished: ").append(Fmt.date(System.currentTimeMillis()))
                .append("\nRecovered: ").append(r.ok).append("  Failed: ").append(r.failed).append('\n');
        try {
            write(new File(dir, "custody_log.txt"), r.log.toString().getBytes(StandardCharsets.UTF_8));
            byte[] enc = CryptoVault.encrypt(r.log.toString().getBytes(StandardCharsets.UTF_8));
            write(new File(ctx.getFilesDir(), "custody_" + Fmt.stamp() + ".fae"), enc);
        } catch (Throwable ignored) {
        }
        return r;
    }

    private static void copyOne(Context ctx, RecoveredItem it, File out) throws IOException {
        try (OutputStream os = new FileOutputStream(out)) {
            if (it.isCarved()) {
                try (RandomAccessFile raf = new RandomAccessFile(new File(it.path), "r")) {
                    raf.seek(it.carveOffset);
                    byte[] buf = new byte[65536];
                    long left = it.carveLength;
                    while (left > 0) {
                        int n = raf.read(buf, 0, (int) Math.min(buf.length, left));
                        if (n < 0) break;
                        os.write(buf, 0, n);
                        left -= n;
                    }
                }
            } else {
                InputStream in = null;
                try {
                    if (it.path != null && new File(it.path).canRead()) in = new FileInputStream(it.path);
                    else if (it.uri != null) in = ctx.getContentResolver().openInputStream(it.uri);
                    if (in == null) throw new IOException("source not readable");
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) os.write(buf, 0, n);
                } finally {
                    if (in != null) in.close();
                }
            }
        }
        if (!it.isCarved() && it.modified > 0) //noinspection ResultOfMethodCallIgnored
            out.setLastModified(it.modified);
    }

    private static void exportRecords(File dir, List<RecoveredItem> recs, Result r) throws IOException {
        StringBuilder sms = new StringBuilder("\"Contact / Type\",\"Date\",\"Source\",\"Message\"\n");
        StringBuilder calls = new StringBuilder("\"Name / Number\",\"Date\",\"Source\",\"Details\"\n");
        StringBuilder vcf = new StringBuilder();
        StringBuilder ctxt = new StringBuilder("\"Name\",\"Numbers / E-mails\",\"Source\",\"Details\"\n");
        StringBuilder frag = new StringBuilder();
        int ns = 0, nc = 0, nl = 0, nf = 0;
        for (RecoveredItem it : recs) {
            switch (it.category) {
                case SMS:
                    sms.append(Fmt.csv(it.name)).append(',').append(Fmt.csv(Fmt.date(it.modified))).append(',')
                            .append(Fmt.csv(it.source)).append(',').append(Fmt.csv(it.recordText)).append('\n');
                    ns++;
                    break;
                case CALL:
                    calls.append(Fmt.csv(it.name)).append(',').append(Fmt.csv(Fmt.date(it.modified))).append(',')
                            .append(Fmt.csv(it.source)).append(',').append(Fmt.csv(it.recordText)).append('\n');
                    nl++;
                    break;
                case CONTACT:
                    ctxt.append(Fmt.csv(it.name)).append(',').append(Fmt.csv(it.recordText)).append(',')
                            .append(Fmt.csv(it.source)).append(',').append(Fmt.csv(it.detail)).append('\n');
                    vcf.append("BEGIN:VCARD\nVERSION:3.0\nFN:").append(vc(it.name)).append('\n');
                    if (it.recordText != null) for (String v : it.recordText.split(";")) {
                        v = v.trim();
                        if (v.isEmpty() || v.startsWith("(")) continue;
                        vcf.append(v.contains("@") ? "EMAIL:" : "TEL:").append(vc(v)).append('\n');
                    }
                    vcf.append("END:VCARD\n");
                    nc++;
                    break;
                default:
                    frag.append('[').append(it.source).append("] ").append(it.name).append(" - ").append(it.detail)
                            .append("\n    ").append(it.recordText).append("\n\n");
                    nf++;
                    break;
            }
        }
        if (ns > 0) { write(new File(dir, "SMS_recovered.csv"), bom(sms)); r.ok += ns; r.log.append("EXPORTED  | SMS_recovered.csv | ").append(ns).append(" records\n"); }
        if (nl > 0) { write(new File(dir, "CallLogs_recovered.csv"), bom(calls)); r.ok += nl; r.log.append("EXPORTED  | CallLogs_recovered.csv | ").append(nl).append(" records\n"); }
        if (nc > 0) {
            write(new File(dir, "Contacts_recovered.csv"), bom(ctxt));
            write(new File(dir, "Contacts_recovered.vcf"), vcf.toString().getBytes(StandardCharsets.UTF_8));
            r.ok += nc;
            r.log.append("EXPORTED  | Contacts_recovered.csv/.vcf | ").append(nc).append(" records\n");
        }
        if (nf > 0) { write(new File(dir, "Database_fragments.txt"), frag.toString().getBytes(StandardCharsets.UTF_8)); r.ok += nf; r.log.append("EXPORTED  | Database_fragments.txt | ").append(nf).append(" fragments\n"); }
        for (String n : new String[]{"SMS_recovered.csv", "CallLogs_recovered.csv", "Contacts_recovered.csv", "Contacts_recovered.vcf", "Database_fragments.txt"}) {
            File f = new File(dir, n);
            if (f.exists()) r.log.append("HASH      | ").append(n).append(" | SHA-256 ").append(sha256(f)).append('\n');
        }
    }

    private static String vc(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\n", " ").replace(",", "\\,").replace(";", "\\;");
    }

    private static byte[] bom(StringBuilder sb) {
        byte[] body = sb.toString().getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[body.length + 3];
        out[0] = (byte) 0xEF; out[1] = (byte) 0xBB; out[2] = (byte) 0xBF;
        System.arraycopy(body, 0, out, 3, body.length);
        return out;
    }

    static void write(File f, byte[] data) throws IOException {
        try (FileOutputStream os = new FileOutputStream(f)) {
            os.write(data);
        }
    }

    private static File unique(File dir, String name) {
        File f = new File(dir, name);
        int i = 1;
        int d = name.lastIndexOf('.');
        String base = d > 0 ? name.substring(0, d) : name, ext = d > 0 ? name.substring(d) : "";
        while (f.exists()) f = new File(dir, base + "(" + (i++) + ")" + ext);
        return f;
    }

    public static String sha256(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(f)) {
            byte[] b = new byte[65536];
            int n;
            while ((n = in.read(b)) > 0) md.update(b, 0, n);
        }
        StringBuilder sb = new StringBuilder();
        for (byte x : md.digest()) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
