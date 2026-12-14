package com.forensicacademy.recoverypro;

import android.annotation.SuppressLint;
import android.content.ContentUris;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Forensic scan engine.
 *
 * BASIC : Android Trash / MediaStore recycle bin, known recycle & trash folders, hidden dot-files,
 *         temp / orphan files carrying media signatures, disguised files, backup artefacts.
 * DEEP  : everything above +  header check of every media/document file, signature carving inside
 *         cache / thumbnail / temp containers, data appended after JPEG/PNG end markers,
 *         SQLite freelist / freeblock carving, WAL / journal string recovery, root-mode DB acquisition.
 */
public class ScanEngine implements Runnable, FileCarver.Cancel {

    public interface Listener {
        void onProgress(String stage, String current, long scanned, int found);

        void onDone(boolean cancelled);
    }

    private final Context ctx;
    private final boolean deep;
    private final EnumSet<Category> enabled;
    private final Listener ls;
    private final ScanRepository repo = ScanRepository.get();
    private final Set<String> seen = new HashSet<>();
    private volatile boolean cancelled;
    private long scanned;
    private long lastTick;
    private String stage = "";

    public ScanEngine(Context c, boolean deep, EnumSet<Category> enabled, Listener l) {
        this.ctx = c.getApplicationContext();
        this.deep = deep;
        this.enabled = enabled;
        this.ls = l;
    }

    public void cancel() {
        cancelled = true;
    }

    @Override
    public boolean isCancelled() {
        return cancelled;
    }

    void note(String n) {
        repo.note(n);
    }

    void tick(String st, String current) {
        stage = st;
        long now = System.currentTimeMillis();
        if (now - lastTick > 150) {
            lastTick = now;
            ls.onProgress(st, current == null ? "" : current, scanned, repo.size());
        }
    }

    /** Central gate: category filter, de-duplication, size cap. */
    synchronized void addItem(RecoveredItem it) {
        if (repo.size() >= Const.MAX_ITEMS) return;
        Category c = it.category;
        boolean fileCat = c == Category.PHOTO || c == Category.VIDEO || c == Category.AUDIO
                || c == Category.DOCUMENT || c == Category.OTHER;
        if (fileCat && !enabled.contains(c)) return;
        if ((c == Category.HIDDEN || c == Category.BACKUP || c == Category.DB_FRAGMENT) && !anyFiles()) return;
        if (!it.isRecord()) {
            String key = (it.path != null ? it.path : String.valueOf(it.uri)) + "#" + it.carveOffset;
            if (!seen.add(key)) return;
        }
        repo.add(it);
        LiveExporter.add(it);
    }

    private boolean anyFiles() {
        return enabled.contains(Category.PHOTO) || enabled.contains(Category.VIDEO) || enabled.contains(Category.AUDIO)
                || enabled.contains(Category.DOCUMENT) || enabled.contains(Category.OTHER);
    }

    @Override
    public void run() {
        repo.begin(deep);
        LiveExporter.begin(ctx, deep);
        try {
            if (anyFiles()) {
                tick("Android Trash / MediaStore", "");
                scanMediaStoreTrash();
                if (!cancelled) walkStorage();
            }
            if (!cancelled && enabled.contains(Category.SMS)) TelephonyScanner.scanSms(ctx, this);
            if (!cancelled && enabled.contains(Category.CONTACT)) TelephonyScanner.scanContacts(ctx, this);
            if (!cancelled && enabled.contains(Category.CALL)) TelephonyScanner.scanCalls(ctx, this);
            if (!cancelled && deep && SecurityGuard.isRooted()
                    && (enabled.contains(Category.SMS) || enabled.contains(Category.CONTACT) || enabled.contains(Category.CALL))) {
                RootCarver.run(ctx, this);
            }
        } catch (Throwable t) {
            repo.note("Scan stopped by error: " + t.getClass().getSimpleName());
        }
        repo.finish(scanned);
        LiveExporter.scanFinished(scanned);
        ls.onDone(cancelled);
        if (Session.autoRecover && repo.size() > 0) autoRecover();
        else LiveExporter.state("done");
    }

    /** Recovers every record + every file with confidence >= 60 (and <= 200 MB) into a Recovery_<time> session folder. */
    private void autoRecover() {
        LiveExporter.state("recovering");
        List<RecoveredItem> sel = new java.util.ArrayList<>();
        for (RecoveredItem it : repo.snapshot()) {
            long sz = it.isCarved() ? it.carveLength : it.size;
            if (it.isRecord() || (it.confidence >= 60 && sz <= 200L * 1024 * 1024)) sel.add(it);
        }
        try {
            Recoverer.recover(ctx, sel, (done, total, name) -> LiveExporter.progress(done, total));
        } catch (Throwable t) {
            repo.note("Auto-recover failed: " + t.getClass().getSimpleName());
        }
        LiveExporter.state("done");
    }

    // ------------------------------------------------------------------ MediaStore trash / pending
    @SuppressLint("InlinedApi")
    private void scanMediaStoreTrash() {
        if (Build.VERSION.SDK_INT < 30) {
            repo.note("MediaStore trash needs Android 11+; older devices rely on folder / file scanning.");
            return;
        }
        Uri files = MediaStore.Files.getContentUri("external");
        String[] proj = {MediaStore.MediaColumns._ID, MediaStore.MediaColumns.DISPLAY_NAME, MediaStore.MediaColumns.SIZE,
                MediaStore.MediaColumns.DATE_MODIFIED, MediaStore.MediaColumns.MIME_TYPE, MediaStore.MediaColumns.DATA,
                MediaStore.MediaColumns.DATE_EXPIRES};
        for (int mode = 0; mode < 2 && !cancelled; mode++) {
            Bundle b = new Bundle();
            b.putInt(mode == 0 ? MediaStore.QUERY_ARG_MATCH_TRASHED : MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_ONLY);
            try (Cursor c = ctx.getContentResolver().query(files, proj, b, null)) {
                if (c == null) continue;
                while (c.moveToNext() && !cancelled) {
                    RecoveredItem it = new RecoveredItem();
                    String name = c.getString(1);
                    it.name = name == null ? "unnamed" : name;
                    it.size = c.getLong(2);
                    it.modified = c.getLong(3) * 1000L;
                    it.mime = c.getString(4);
                    it.path = c.getString(5);
                    it.uri = ContentUris.withAppendedId(files, c.getLong(0));
                    long exp = c.getLong(6);
                    it.category = FileSignature.categoryForMime(it.mime, it.name);
                    if (mode == 0) {
                        it.source = "MediaStore Recycle Bin (trashed)";
                        it.confidence = 95;
                        it.detail = exp > 0 ? "Auto-purge scheduled: " + Fmt.date(exp * 1000L) : "In trash";
                    } else {
                        it.source = "MediaStore pending / unfinished item";
                        it.confidence = 60;
                        it.detail = "Incomplete write or interrupted download";
                    }
                    addItem(it);
                    tick("Android Trash / MediaStore", it.name);
                }
            } catch (Throwable t) {
                repo.note("MediaStore query failed: " + t.getClass().getSimpleName());
            }
        }
    }

    // ------------------------------------------------------------------ file-system walk
    private static final String[] TRASH_MARKERS = {"/.trash", "/trash", "/.recycle", "/recycle", "/lost.dir",
            "/.globaltrash", "/.gallery_trash", "/.thumbnails", "/.deleted", "/deleted", "/.cache/trash"};
    private static final Set<String> TMP_EXT = new HashSet<>(Arrays.asList(
            "tmp", "temp", "bak", "old", "cache", "dat", "bin", "chk", "orig", "dmp", "crdownload", "part",
            "partial", "download", "thumb", "thumbdata", "temporary", "swp"));
    private static final Set<String> INCOMPLETE = new HashSet<>(Arrays.asList("crdownload", "part", "partial", "download"));
    private static final Set<String> CARVE_EXT = new HashSet<>(Arrays.asList(
            "tmp", "temp", "bak", "old", "cache", "dat", "bin", "chk", "orig", "dmp", "thumb", "thumbdata",
            "temporary", "db-journal", "journal", "swp", ""));

    private List<File> roots() {
        Set<String> s = new LinkedHashSet<>();
        s.add(Environment.getExternalStorageDirectory().getAbsolutePath());
        File[] ext = ctx.getExternalFilesDirs(null);
        if (ext != null) {
            for (File f : ext) {
                if (f == null) continue;
                String p = f.getAbsolutePath();
                int k = p.indexOf("/Android/data");
                if (k > 0) s.add(p.substring(0, k));
            }
        }
        java.util.ArrayList<File> out = new java.util.ArrayList<>();
        for (String p : s) out.add(new File(p));
        return out;
    }

    private void walkStorage() {
        for (File root : roots()) {
            if (cancelled) return;
            ArrayDeque<File> stack = new ArrayDeque<>();
            stack.push(root);
            while (!stack.isEmpty() && !cancelled) {
                File dir = stack.pop();
                String dp = dir.getAbsolutePath();
                if (dp.contains("/" + Const.OUT_DIR)) continue;               // never scan our own output
                if (dp.endsWith("/Android/obb")) continue;
                if (!deep && (dp.contains("/Android/data") || dp.contains("/Android/media"))) continue;
                try {
                    if (java.nio.file.Files.isSymbolicLink(dir.toPath())) continue;
                } catch (Throwable ignored) {
                }
                File[] kids = dir.listFiles();
                if (kids == null) continue;
                for (File f : kids) {
                    if (cancelled) return;
                    if (f.isDirectory()) {
                        stack.push(f);
                    } else {
                        scanned++;
                        try {
                            processFile(f);
                        } catch (Throwable ignored) {
                        }
                        if ((scanned & 31) == 0) tick(deep ? "Deep scan" : "Basic scan", f.getAbsolutePath());
                    }
                }
            }
        }
    }

    private static boolean isTrashPath(String lp) {
        for (String m : TRASH_MARKERS) if (lp.contains(m)) return true;
        return false;
    }

    private static byte[] head(File f, int n) {
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] b = new byte[n];
            int r = in.read(b);
            return r <= 0 ? null : (r == n ? b : Arrays.copyOf(b, r));
        } catch (IOException e) {
            return null;
        }
    }

    private void processFile(File f) {
        long len = f.length();
        if (len < 64) return;
        String name = f.getName();
        String lname = name.toLowerCase(Locale.ROOT);
        String ext = FileSignature.extOf(name);
        String path = f.getAbsolutePath();
        String lp = path.toLowerCase(Locale.ROOT);
        if (seen.contains(path + "#-1")) return;                          // already reported via MediaStore

        boolean trashedName = name.startsWith(".trashed-");
        boolean hidden = name.startsWith(".") && !trashedName && !lname.equals(".nomedia");
        boolean inTrash = isTrashPath(lp);
        boolean thumbs = lp.contains("/.thumbnails") || lname.startsWith(".thumbdata") || lname.contains("thumbdata");
        boolean tmpLike = TMP_EXT.contains(ext) || ext.isEmpty();
        boolean visible = FileSignature.categoryForExt(ext) != Category.OTHER;

        // --- backup artefacts (name / extension based)
        String bk = backupKind(lname, ext);
        if (bk != null) {
            addFile(f, name, Category.BACKUP, bk, 80, null, null);
            if (!(deep && ext.equals("db"))) return;
        }

        // --- Android 11+ trash file: .trashed-<expiry>-<original name>
        if (trashedName) {
            String orig = name.substring(9);
            String detail = null;
            int d = orig.indexOf('-');
            if (d > 0) {
                try {
                    long exp = Long.parseLong(orig.substring(0, d)) * 1000L;
                    detail = "Permanent deletion scheduled: " + Fmt.date(exp);
                    orig = orig.substring(d + 1);
                } catch (NumberFormatException ignored) {
                }
            }
            byte[] h = head(f, 64);
            FileSignature.Sig sig = FileSignature.detect(h, h == null ? 0 : h.length);
            addFile(f, orig, FileSignature.catFor(sig, FileSignature.extOf(orig)), "Android Trash file (.trashed)", 95, detail, sig);
            return;
        }

        // --- thumbnail caches: remnants of photos that may no longer exist
        if (thumbs) {
            if (lname.contains("thumbdata")) {
                if (deep && len >= 4096) carveFile(f, "Thumbnail database container");
                else addFile(f, name, Category.OTHER, "Thumbnail database (holds many photo thumbnails)", 55, null, null);
            } else {
                byte[] h = head(f, 64);
                FileSignature.Sig sig = FileSignature.detect(h, h == null ? 0 : h.length);
                if (sig != null) addFile(f, name, Category.PHOTO, "Thumbnail cache (remnant of a possibly deleted photo)", 60, null, sig);
            }
            return;
        }

        // --- recycle / trash folders
        if (inTrash) {
            byte[] h = head(f, 64);
            FileSignature.Sig sig = FileSignature.detect(h, h == null ? 0 : h.length);
            addFile(f, name, FileSignature.catFor(sig, ext), "Recycle / trash folder", 85, null, sig);
            if (deep && sig == null && len >= 4096 && len <= 700L * 1024 * 1024) carveFile(f, "Trash container");
            return;
        }

        boolean needHead = hidden || tmpLike || (deep && visible);
        FileSignature.Sig sig = null;
        if (needHead) {
            byte[] h = head(f, 64);
            sig = FileSignature.detect(h, h == null ? 0 : h.length);
        }

        // --- hidden dot-files carrying real content
        if (hidden && (sig != null || visible)) {
            String t = sig != null ? sig.label : "file";
            addFile(f, "[" + t + "] " + name, Category.HIDDEN, "Hidden file (dot-prefixed name)", 70,
                    "Real type: " + (sig != null ? sig.label : "by extension"), sig);
            if (deep && sig != null) trailingCheck(f, sig);
            return;
        }

        // --- orphan temp / cache files with real media signature
        if (tmpLike && sig != null && !(ext.isEmpty() && hidden)) {
            boolean inc = INCOMPLETE.contains(ext);
            addFile(f, name, FileSignature.catFor(sig, ext),
                    inc ? "Incomplete download (partial file)" : "Orphaned temp / cache file with " + sig.label + " signature",
                    inc ? 65 : 72, "Real type: " + sig.label, sig);
            if (deep && !inc) trailingCheck(f, sig);
            return;
        }

        // --- disguised file: extension lies about content
        if (deep && sig != null && FileSignature.isDisguised(sig, ext)) {
            addFile(f, name, Category.HIDDEN, "Disguised file: extension ." + ext + " but content is " + sig.label, 85,
                    "Real type: " + sig.label + " (header mismatch)", sig);
            return;
        }

        // --- deep-only inspections of normal-looking files
        if (deep) {
            if (sig != null && (sig.ext.equals("jpg") || sig.ext.equals("png"))) trailingCheck(f, sig);
            if (SqliteCarver.isSqlite(f) || ext.equals("db-wal") || ext.equals("db-journal") || lname.endsWith("-wal") || lname.endsWith("-journal")
                    || ext.equals("sqlite") || ext.equals("sqlite3")) {
                carveDatabase(f);
                return;
            }
            if (CARVE_EXT.contains(ext) && len >= 4096 && len <= 700L * 1024 * 1024) carveFile(f, "Container / cache file");
        }
    }

    /** Quick O(1) tail test; full carve only if the end marker is missing. */
    private void trailingCheck(File f, FileSignature.Sig sig) {
        long len = f.length();
        if (len < 4096) return;
        try (RandomAccessFile r = new RandomAccessFile(f, "r")) {
            byte[] tail = new byte[12];
            r.seek(len - 12);
            r.readFully(tail);
            boolean clean;
            if (sig.ext.equals("jpg")) clean = (tail[10] & 0xFF) == 0xFF && (tail[11] & 0xFF) == 0xD9;
            else clean = new String(tail, 4, 4, java.nio.charset.StandardCharsets.ISO_8859_1).equals("IEND");
            if (clean) return;
        } catch (IOException e) {
            return;
        }
        if (len <= 400L * 1024 * 1024) carveFile(f, "Image with non-standard tail");
    }

    private void carveFile(File f, String why) {
        tick("Signature carving", f.getAbsolutePath());
        try {
            List<FileCarver.Hit> hits = FileCarver.carve(f, this);
            for (FileCarver.Hit h : hits) {
                RecoveredItem it = new RecoveredItem();
                it.category = h.cat;
                it.name = String.format(Locale.US, "carved_%s_%08X.%s", Fmt.safeName(stripExt(f.getName())), h.offset, h.ext);
                it.path = f.getAbsolutePath();
                it.mime = h.mime;
                it.size = h.length;
                it.modified = f.lastModified();
                it.carveOffset = h.offset;
                it.carveLength = h.length;
                it.source = "Signature carving: " + why;
                it.detail = h.note + " | container " + f.getName() + " @ 0x" + Long.toHexString(h.offset);
                it.confidence = h.confidence;
                addItem(it);
            }
        } catch (Throwable ignored) {
        }
    }

    private void carveDatabase(File f) {
        tick("SQLite carving", f.getAbsolutePath());
        long len = f.length();
        if (len > 400L * 1024 * 1024) return;
        try {
            String ln = f.getName().toLowerCase(Locale.ROOT);
            List<SqliteCarver.Frag> frags = (ln.endsWith("-wal") || ln.endsWith("-journal") || ln.endsWith(".db-wal") || ln.endsWith(".db-journal"))
                    ? SqliteCarver.rawStrings(f, 64L * 1024 * 1024, 400, this)
                    : SqliteCarver.carve(f, 400, this);
            if (frags.isEmpty()) return;
            for (SqliteCarver.Frag fr : frags) {
                RecoveredItem it = new RecoveredItem();
                it.category = Category.DB_FRAGMENT;
                it.name = f.getName();
                it.path = f.getAbsolutePath();
                it.recordText = fr.text;
                it.modified = f.lastModified();
                it.source = "SQLite carving - " + fr.kind;
                it.detail = "Page " + fr.page + " of " + f.getAbsolutePath();
                it.confidence = fr.kind.startsWith("Deleted") ? 80 : 65;
                addItem(it);
            }
        } catch (Throwable ignored) {
        }
    }

    private void addFile(File f, String name, Category c, String source, int conf, String detail, FileSignature.Sig sig) {
        RecoveredItem it = new RecoveredItem();
        it.category = c;
        it.name = name;
        it.path = f.getAbsolutePath();
        it.size = f.length();
        it.modified = f.lastModified();
        it.source = source;
        it.confidence = conf;
        it.detail = detail;
        it.mime = sig != null ? sig.mime : null;
        addItem(it);
    }

    private static String stripExt(String n) {
        int d = n.lastIndexOf('.');
        return d > 0 ? n.substring(0, d) : n;
    }

    private static String backupKind(String lname, String ext) {
        if (ext.equals("vcf")) return "Contacts backup (vCard)";
        if (ext.equals("ab")) return "Android ADB backup";
        if (lname.contains("msgstore") || ext.startsWith("crypt1")) return "WhatsApp message database / backup (encrypted)";
        boolean txt = ext.equals("xml") || ext.equals("json") || ext.equals("csv") || ext.equals("db") || ext.equals("zip") || ext.equals("bak");
        if (txt && lname.contains("sms")) return "SMS backup file";
        if (txt && (lname.contains("calllog") || lname.contains("call_log") || lname.contains("calls-"))) return "Call-log backup file";
        if (txt && lname.contains("contacts")) return "Contacts backup file";
        return null;
    }
}
