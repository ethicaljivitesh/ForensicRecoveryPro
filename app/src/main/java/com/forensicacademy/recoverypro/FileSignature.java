package com.forensicacademy.recoverypro;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Magic-number (header) based file identification - the core of forensic file typing. */
public final class FileSignature {
    private FileSignature() {}

    public static final class Sig {
        public final String ext, mime, label;
        public final Category cat;

        Sig(String ext, String mime, Category cat, String label) {
            this.ext = ext;
            this.mime = mime;
            this.cat = cat;
            this.label = label;
        }
    }

    private static Sig s(String e, String m, Category c, String l) {
        return new Sig(e, m, c, l);
    }

    private static boolean is(byte[] h, int off, int... sig) {
        if (h.length < off + sig.length) return false;
        for (int i = 0; i < sig.length; i++) if ((h[off + i] & 0xFF) != sig[i]) return false;
        return true;
    }

    public static Sig detect(byte[] h, int n) {
        if (h == null || n < 4) return null;
        if (h.length > n) h = Arrays.copyOf(h, n);
        if (is(h, 0, 0xFF, 0xD8, 0xFF)) return s("jpg", "image/jpeg", Category.PHOTO, "JPEG image");
        if (is(h, 0, 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A)) return s("png", "image/png", Category.PHOTO, "PNG image");
        if (is(h, 0, 'G', 'I', 'F', '8')) return s("gif", "image/gif", Category.PHOTO, "GIF image");
        if (is(h, 0, 'R', 'I', 'F', 'F') && h.length >= 12) {
            if (is(h, 8, 'W', 'E', 'B', 'P')) return s("webp", "image/webp", Category.PHOTO, "WebP image");
            if (is(h, 8, 'W', 'A', 'V', 'E')) return s("wav", "audio/wav", Category.AUDIO, "WAV audio");
            if (is(h, 8, 'A', 'V', 'I', ' ')) return s("avi", "video/x-msvideo", Category.VIDEO, "AVI video");
        }
        if (h.length >= 12 && is(h, 4, 'f', 't', 'y', 'p')) {
            String b = new String(h, 8, 4, StandardCharsets.ISO_8859_1);
            return brand(b);
        }
        if (is(h, 0, 'I', 'D', '3')) return s("mp3", "audio/mpeg", Category.AUDIO, "MP3 audio");
        if (is(h, 0, 'O', 'g', 'g', 'S')) return s("ogg", "audio/ogg", Category.AUDIO, "OGG audio");
        if (is(h, 0, 'f', 'L', 'a', 'C')) return s("flac", "audio/flac", Category.AUDIO, "FLAC audio");
        if (is(h, 0, '#', '!', 'A', 'M')) return s("amr", "audio/amr", Category.AUDIO, "AMR voice");
        if (is(h, 0, 0x1A, 0x45, 0xDF, 0xA3)) return s("mkv", "video/x-matroska", Category.VIDEO, "Matroska/WebM video");
        if (is(h, 0, 'F', 'L', 'V', 0x01)) return s("flv", "video/x-flv", Category.VIDEO, "FLV video");
        if (is(h, 0, '%', 'P', 'D', 'F')) return s("pdf", "application/pdf", Category.DOCUMENT, "PDF document");
        if (is(h, 0, 'P', 'K', 0x03, 0x04)) return s("zip", "application/zip", Category.OTHER, "ZIP / Office / APK container");
        if (is(h, 0, 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)) return s("doc", "application/msword", Category.DOCUMENT, "Legacy Office (OLE2)");
        if (is(h, 0, '{', '\\', 'r', 't', 'f')) return s("rtf", "application/rtf", Category.DOCUMENT, "RTF document");
        if (is(h, 0, 'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f')) return s("db", "application/vnd.sqlite3", Category.OTHER, "SQLite database");
        if (is(h, 0, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) return s("7z", "application/x-7z-compressed", Category.OTHER, "7-Zip archive");
        if (is(h, 0, 'R', 'a', 'r', '!')) return s("rar", "application/vnd.rar", Category.OTHER, "RAR archive");
        if (is(h, 0, 0x1F, 0x8B, 0x08)) return s("gz", "application/gzip", Category.OTHER, "GZIP archive");
        if (is(h, 0, 0x7F, 'E', 'L', 'F')) return s("elf", "application/x-elf", Category.OTHER, "ELF executable");
        if (is(h, 0, 'd', 'e', 'x', 0x0A)) return s("dex", "application/x-dex", Category.OTHER, "Dalvik executable");
        if (h.length >= 11 && is(h, 0, 'B', 'E', 'G', 'I', 'N', ':', 'V', 'C', 'A', 'R', 'D'))
            return s("vcf", "text/x-vcard", Category.BACKUP, "vCard contacts");
        if (h.length >= 14 && is(h, 0, 'A', 'N', 'D', 'R', 'O', 'I', 'D', ' ', 'B', 'A', 'C', 'K', 'U', 'P'))
            return s("ab", "application/octet-stream", Category.BACKUP, "Android ADB backup");
        return null;
    }

    private static Sig brand(String b) {
        switch (b) {
            case "heic": case "heix": case "mif1": case "msf1": case "hevc":
                return s("heic", "image/heic", Category.PHOTO, "HEIC image");
            case "M4A ": case "M4B ":
                return s("m4a", "audio/mp4", Category.AUDIO, "M4A audio");
            case "qt  ":
                return s("mov", "video/quicktime", Category.VIDEO, "QuickTime video");
            default:
                if (b.startsWith("3gp") || b.startsWith("3g2"))
                    return s("3gp", "video/3gpp", Category.VIDEO, "3GP video");
                return s("mp4", "video/mp4", Category.VIDEO, "MP4 video");
        }
    }

    // ---------- extension helpers ----------
    private static final Map<String, String> FAMILY = new HashMap<>();
    static {
        FAMILY.put("jpg", "jpg,jpeg,jpe,jfif,thumb");
        FAMILY.put("png", "png");
        FAMILY.put("gif", "gif");
        FAMILY.put("webp", "webp");
        FAMILY.put("heic", "heic,heif");
        FAMILY.put("mp4", "mp4,m4v,mov,3gp,3g2,mp4v,m4a,m4b");
        FAMILY.put("mov", "mov,mp4,m4v");
        FAMILY.put("m4a", "m4a,m4b,mp4,aac,3gp");
        FAMILY.put("3gp", "3gp,3g2,mp4,m4a,amr");
        FAMILY.put("mp3", "mp3,mp2,mpga");
        FAMILY.put("ogg", "ogg,oga,opus,ogv");
        FAMILY.put("flac", "flac");
        FAMILY.put("wav", "wav");
        FAMILY.put("amr", "amr,3ga");
        FAMILY.put("mkv", "mkv,webm");
        FAMILY.put("avi", "avi");
        FAMILY.put("flv", "flv");
        FAMILY.put("pdf", "pdf");
        FAMILY.put("zip", "zip,docx,xlsx,pptx,apk,jar,odt,ods,odp,epub,xapk,apks,aab,kmz,cbz,apkm");
        FAMILY.put("doc", "doc,xls,ppt,msg,msi,dot,xlt,pps");
        FAMILY.put("rtf", "rtf,doc");
        FAMILY.put("db", "db,sqlite,sqlite3,db3,sqlitedb");
        FAMILY.put("7z", "7z");
        FAMILY.put("rar", "rar");
        FAMILY.put("gz", "gz,tgz,gzip");
        FAMILY.put("elf", "so,elf,bin,o");
        FAMILY.put("dex", "dex,odex,vdex");
        FAMILY.put("vcf", "vcf");
        FAMILY.put("ab", "ab");
    }

    private static final Set<String> VISIBLE_EXT = new HashSet<>(Arrays.asList(
            "jpg", "jpeg", "png", "gif", "webp", "mp4", "3gp", "mkv", "avi", "mov", "mp3", "wav", "ogg",
            "m4a", "aac", "amr", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
            "log", "html", "xml", "json"));

    /** True when the file claims a common media/doc extension that does not fit its real content. */
    public static boolean isDisguised(Sig sig, String fileExt) {
        if (sig == null || fileExt == null || fileExt.isEmpty()) return false;
        if (!VISIBLE_EXT.contains(fileExt)) return false;
        String fam = FAMILY.get(sig.ext);
        return fam == null || !Arrays.asList(fam.split(",")).contains(fileExt);
    }

    public static String extOf(String name) {
        if (name == null) return "";
        int d = name.lastIndexOf('.');
        if (d < 0 || d == name.length() - 1) return "";
        return name.substring(d + 1).toLowerCase(Locale.ROOT);
    }

    private static final Set<String> PHOTO = new HashSet<>(Arrays.asList("jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "heif", "dng", "jfif", "thumb"));
    private static final Set<String> VIDEO = new HashSet<>(Arrays.asList("mp4", "3gp", "mkv", "avi", "mov", "webm", "flv", "m4v", "mpg", "mpeg", "wmv", "3g2"));
    private static final Set<String> AUDIO = new HashSet<>(Arrays.asList("mp3", "wav", "ogg", "m4a", "aac", "amr", "flac", "opus", "wma", "3ga", "mid"));
    private static final Set<String> DOC = new HashSet<>(Arrays.asList("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "odt", "ods", "odp", "epub", "html", "xml", "json", "log"));

    public static Category categoryForExt(String ext) {
        if (PHOTO.contains(ext)) return Category.PHOTO;
        if (VIDEO.contains(ext)) return Category.VIDEO;
        if (AUDIO.contains(ext)) return Category.AUDIO;
        if (DOC.contains(ext)) return Category.DOCUMENT;
        return Category.OTHER;
    }

    public static Category categoryForMime(String mime, String name) {
        if (mime != null) {
            if (mime.startsWith("image/")) return Category.PHOTO;
            if (mime.startsWith("video/")) return Category.VIDEO;
            if (mime.startsWith("audio/")) return Category.AUDIO;
            if (mime.startsWith("text/") || mime.equals("application/pdf") || mime.contains("word")
                    || mime.contains("excel") || mime.contains("powerpoint") || mime.contains("officedocument")
                    || mime.contains("opendocument")) return Category.DOCUMENT;
        }
        return categoryForExt(extOf(name));
    }

    /** Combine header and extension evidence into one category. */
    public static Category catFor(Sig sig, String ext) {
        Category ec = categoryForExt(ext);
        if (sig == null) return ec;
        if (sig.cat == Category.OTHER && ec != Category.OTHER) return ec;
        return sig.cat;
    }
}
