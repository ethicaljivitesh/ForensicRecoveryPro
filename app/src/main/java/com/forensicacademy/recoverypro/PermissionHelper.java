package com.forensicacademy.recoverypro;

import android.Manifest;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.List;

public final class PermissionHelper {
    private PermissionHelper() {}

    public static boolean has(Context c, String p) {
        return c.checkSelfPermission(p) == PackageManager.PERMISSION_GRANTED;
    }

    /** All runtime permissions this app can ask for on the current Android version. */
    public static String[] runtime() {
        List<String> l = new ArrayList<>();
        l.add(Manifest.permission.READ_SMS);
        l.add(Manifest.permission.READ_CONTACTS);
        l.add(Manifest.permission.READ_CALL_LOG);
        if (Build.VERSION.SDK_INT >= 33) {
            l.add(Manifest.permission.READ_MEDIA_IMAGES);
            l.add(Manifest.permission.READ_MEDIA_VIDEO);
            l.add(Manifest.permission.READ_MEDIA_AUDIO);
        } else {
            l.add(Manifest.permission.READ_EXTERNAL_STORAGE);
            l.add(Manifest.permission.WRITE_EXTERNAL_STORAGE);
        }
        if (Build.VERSION.SDK_INT >= 29) l.add(Manifest.permission.ACCESS_MEDIA_LOCATION);
        return l.toArray(new String[0]);
    }

    public static String[] missingRuntime(Context c) {
        List<String> l = new ArrayList<>();
        for (String p : runtime()) if (!has(c, p)) l.add(p);
        return l.toArray(new String[0]);
    }

    public static boolean hasAllFiles(Context c) {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return has(c, Manifest.permission.READ_EXTERNAL_STORAGE);
    }

    /** Enough access to look at shared storage at all. */
    public static boolean hasStorage(Context c) {
        if (hasAllFiles(c)) return true;
        if (Build.VERSION.SDK_INT >= 33)
            return has(c, Manifest.permission.READ_MEDIA_IMAGES) || has(c, Manifest.permission.READ_MEDIA_VIDEO)
                    || has(c, Manifest.permission.READ_MEDIA_AUDIO);
        return has(c, Manifest.permission.READ_EXTERNAL_STORAGE);
    }

    public static Intent allFilesIntent(Context c) {
        return new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + c.getPackageName()));
    }

    public static String status(Context c) {
        StringBuilder sb = new StringBuilder();
        boolean media = Build.VERSION.SDK_INT >= 33
                ? has(c, Manifest.permission.READ_MEDIA_IMAGES) && has(c, Manifest.permission.READ_MEDIA_VIDEO) && has(c, Manifest.permission.READ_MEDIA_AUDIO)
                : has(c, Manifest.permission.READ_EXTERNAL_STORAGE);
        sb.append(mark(media)).append(" Photos / videos / audio access\n");
        sb.append(mark(hasAllFiles(c))).append(" All-files access (deep storage scan)\n");
        sb.append(mark(has(c, Manifest.permission.READ_SMS))).append(" SMS\n");
        sb.append(mark(has(c, Manifest.permission.READ_CONTACTS))).append(" Contacts\n");
        sb.append(mark(has(c, Manifest.permission.READ_CALL_LOG))).append(" Call logs");
        return sb.toString();
    }

    private static String mark(boolean ok) {
        return ok ? "\u2705" : "\u274C";
    }
}
