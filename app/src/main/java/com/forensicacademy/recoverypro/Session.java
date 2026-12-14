package com.forensicacademy.recoverypro;

import java.util.EnumSet;

/** Process-wide state shared between screens (never persisted to disk). */
public final class Session {
    private Session() {}

    public static volatile SecurityGuard.Status status;
    public static volatile boolean authenticated;
    public static boolean deep;
    public static EnumSet<Category> enabled = EnumSet.noneOf(Category.class);
    public static volatile ScanEngine engine;
    /** After a scan: automatically recover all findings so the PC tool can pull them over USB. */
    public static volatile boolean autoRecover = true;
}
