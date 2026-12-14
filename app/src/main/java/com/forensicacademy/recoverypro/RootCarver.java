package com.forensicacademy.recoverypro;

import android.content.Context;

import java.io.File;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Optional root-mode acquisition. ONLY runs on a rooted device that grants this app su.
 * It copies the telephony / contacts databases into the private cache, carves deleted records out of them
 * (freelist pages, freeblocks, unallocated space) and wipes the copies afterwards.
 * All paths are compile-time constants - no user input ever reaches the shell.
 */
final class RootCarver {
    private RootCarver() {}

    private static final String[][] TARGETS = {
            {"SMS database (mmssms.db)", "/data/data/com.android.providers.telephony/databases/mmssms.db",
                    "/data/user_de/0/com.android.providers.telephony/databases/mmssms.db"},
            {"Contacts database (contacts2.db)", "/data/data/com.android.providers.contacts/databases/contacts2.db",
                    "/data/user/0/com.android.providers.contacts/databases/contacts2.db"},
            {"Call-log database (calllog.db)", "/data/data/com.android.providers.contacts/databases/calllog.db",
                    "/data/user_de/0/com.android.providers.contacts/databases/calllog.db"},
    };

    static void run(Context ctx, ScanEngine eng) {
        for (int t = 0; t < TARGETS.length && !eng.isCancelled(); t++) {
            String label = TARGETS[t][0];
            eng.tick("Root acquisition", label);
            File dst = new File(ctx.getCacheDir(), "rc_" + t + ".db");
            boolean got = false;
            for (int k = 1; k < TARGETS[t].length && !got; k++) {
                got = copy(TARGETS[t][k], dst);
            }
            if (!got) {
                eng.note("Root: could not read " + label + " (su denied or path differs on this ROM).");
                continue;
            }
            try {
                List<SqliteCarver.Frag> frags = SqliteCarver.carve(dst, 3000, eng);
                Category cat = t == 0 ? Category.SMS : (t == 1 ? Category.CONTACT : Category.CALL);
                for (SqliteCarver.Frag f : frags) {
                    RecoveredItem it = new RecoveredItem();
                    it.category = Category.DB_FRAGMENT;
                    it.name = label + "  [" + cat.label + "]";
                    it.recordText = f.text;
                    it.source = "Root DB carving - " + f.kind;
                    it.detail = "Database page " + f.page;
                    it.confidence = f.kind.startsWith("Deleted") ? 80 : 65;
                    eng.addItem(it);
                }
            } catch (Throwable e) {
                eng.note("Root carving failed for " + label);
            } finally {
                wipe(dst);
            }
        }
    }

    private static boolean copy(String src, File dst) {
        try {
            String cmd = "cp '" + src + "' '" + dst.getAbsolutePath() + "' && chmod 600 '" + dst.getAbsolutePath() + "'";
            Process p = new ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start();
            if (!p.waitFor(20, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return false;
            }
            return p.exitValue() == 0 && dst.length() > 0;
        } catch (Throwable t) {
            return false;
        }
    }

    private static void wipe(File f) {
        try (java.io.RandomAccessFile r = new java.io.RandomAccessFile(f, "rw")) {
            long len = r.length();
            byte[] z = new byte[65536];
            r.seek(0);
            for (long p = 0; p < len; p += z.length) r.write(z, 0, (int) Math.min(z.length, len - p));
        } catch (Throwable ignored) {
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }
}
