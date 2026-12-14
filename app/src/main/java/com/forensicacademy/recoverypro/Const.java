package com.forensicacademy.recoverypro;

/** Hard-coded configuration (compiled in, obfuscated by R8). */
public final class Const {
    private Const() {}

    public static final String TEAM = "Team @FORENSIC ACADEMY";
    public static final String TOOL = "Forensic Recovery Pro";
    public static final String VERSION = "1.0.0";
    public static final String OUT_DIR = "FA_Recovery";
    public static final String KEY_ALIAS = "fa_recovery_vault_key";
    /**
     * Anti-tamper lock. After you build your final APK, paste the SHA-256 fingerprint of its signing
     * certificate here (shown on the home screen footer) and rebuild: any re-signed / modified copy will refuse to run.
     * Leave empty to disable the lock.
     */
    public static final String EXPECTED_CERT_SHA256 = "";
    public static final int MAX_ITEMS = 60000;
}
