package com.forensicacademy.recoverypro;

import android.net.Uri;

public class RecoveredItem {
    public int id;
    public Category category;
    public String name;          // title shown in list
    public String path;          // file path (or container file for carved items)
    public Uri uri;              // MediaStore uri when available
    public String mime;
    public String source;        // technique that found it
    public String detail;        // extra forensic remarks
    public String recordText;    // SMS body / contact numbers / DB fragment text
    public long size;
    public long modified;        // epoch millis
    public int confidence;       // 0-100
    public long carveOffset = -1;
    public long carveLength;
    public boolean selected;

    public boolean isRecord() {
        return category != null && category.isRecord();
    }

    public boolean isCarved() {
        return carveOffset >= 0;
    }
}
