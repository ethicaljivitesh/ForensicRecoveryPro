package com.forensicacademy.recoverypro;

public enum Category {
    PHOTO("Photos", "\uD83D\uDDBC"),
    VIDEO("Videos", "\uD83C\uDFAC"),
    AUDIO("Audio", "\uD83C\uDFB5"),
    DOCUMENT("Documents", "\uD83D\uDCC4"),
    OTHER("Other Files", "\uD83D\uDCC1"),
    HIDDEN("Hidden / Disguised", "\uD83D\uDD75"),
    SMS("SMS", "\uD83D\uDCAC"),
    CONTACT("Contacts", "\uD83D\uDC64"),
    CALL("Call Logs", "\uD83D\uDCDE"),
    DB_FRAGMENT("DB Fragments", "\uD83D\uDDC4"),
    BACKUP("Backups", "\uD83D\uDCBE");

    public final String label;
    public final String icon;

    Category(String label, String icon) {
        this.label = label;
        this.icon = icon;
    }

    /** Items that carry text instead of a file on disk. */
    public boolean isRecord() {
        return this == SMS || this == CONTACT || this == CALL || this == DB_FRAGMENT;
    }
}
