package com.forensicacademy.recoverypro;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.os.Debug;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.MessageDigest;
import java.util.Locale;

/** Runtime application self-protection: anti-debug, anti-hook, anti-tamper, root / emulator awareness. */
public final class SecurityGuard {
    private SecurityGuard() {}

    public static final class Status {
        public boolean debugger, hook, tamper, root, emulator;
        public String certSha256 = "n/a";

        /** Hostile environment - the app refuses to run. */
        public boolean hostile() {
            return debugger || hook || tamper;
        }

        public String summary() {
            StringBuilder sb = new StringBuilder();
            sb.append(hostile() ? "\u26D4 Security: BLOCKED" : "\uD83D\uDD12 Security: OK");
            sb.append("  |  Debugger: ").append(debugger ? "YES" : "no");
            sb.append("  |  Hooking: ").append(hook ? "YES" : "no");
            sb.append("  |  Tamper: ").append(tamper ? "YES" : "no");
            sb.append("\nDevice: ").append(root ? "ROOTED (extra root-mode acquisition available)" : "not rooted");
            if (emulator) sb.append("  |  Emulator detected");
            return sb.toString();
        }
    }

    /** Run on a background thread (opens a local socket for the Frida check). */
    public static Status check(Context c) {
        Status s = new Status();
        try {
            ApplicationInfo ai = c.getApplicationInfo();
            s.debugger = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
                    || (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0 || tracerPid() != 0;
        } catch (Throwable t) {
            s.debugger = false;
        }
        s.hook = mapsHook() || fridaPort();
        s.root = isRooted();
        s.emulator = isEmulator();
        s.certSha256 = certSha256(c);
        if (!Const.EXPECTED_CERT_SHA256.isEmpty()
                && !Const.EXPECTED_CERT_SHA256.equalsIgnoreCase(s.certSha256.replace(":", ""))) {
            s.tamper = true;
        }
        return s;
    }

    private static int tracerPid() {
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/self/status"))) {
            String l;
            while ((l = r.readLine()) != null) {
                if (l.startsWith("TracerPid:")) return Integer.parseInt(l.substring(10).trim());
            }
        } catch (Throwable ignored) {
        }
        return 0;
    }

    private static boolean mapsHook() {
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/self/maps"))) {
            String l;
            while ((l = r.readLine()) != null) {
                String x = l.toLowerCase(Locale.ROOT);
                if (x.contains("frida") || x.contains("gum-js") || x.contains("xposed")
                        || x.contains("substrate") || x.contains("libhook") || x.contains("lsposed")) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean fridaPort() {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", 27042), 120);
            return true;
        } catch (Throwable e) {
            return false;
        }
    }

    public static boolean isRooted() {
        String[] paths = {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/sbin/su",
                "/vendor/bin/su", "/system/app/Superuser.apk", "/data/adb/magisk", "/data/local/xbin/su", "/data/local/bin/su"};
        for (String p : paths) if (new File(p).exists()) return true;
        String tags = Build.TAGS;
        return tags != null && tags.contains("test-keys");
    }

    private static boolean isEmulator() {
        String f = String.valueOf(Build.FINGERPRINT), m = String.valueOf(Build.MODEL), h = String.valueOf(Build.HARDWARE);
        return f.startsWith("generic") || f.contains("emulator") || m.contains("Emulator") || m.contains("Android SDK built")
                || h.contains("goldfish") || h.contains("ranchu");
    }

    @SuppressWarnings("deprecation")
    private static String certSha256(Context c) {
        try {
            PackageManager pm = c.getPackageManager();
            Signature[] sigs;
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo pi = pm.getPackageInfo(c.getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
                SigningInfo si = pi.signingInfo;
                sigs = si.hasMultipleSigners() ? si.getApkContentsSigners() : si.getSigningCertificateHistory();
            } else {
                sigs = pm.getPackageInfo(c.getPackageName(), PackageManager.GET_SIGNATURES).signatures;
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(sigs[0].toByteArray());
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02X", b));
            return sb.toString();
        } catch (Throwable t) {
            return "n/a";
        }
    }
}
