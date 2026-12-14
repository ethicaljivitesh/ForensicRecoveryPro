package com.forensicacademy.recoverypro;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** In-memory result store (kept in RAM only - nothing is written until the examiner chooses to recover). */
public final class ScanRepository {
    private static final ScanRepository I = new ScanRepository();

    public static ScanRepository get() {
        return I;
    }

    private final List<RecoveredItem> items = new ArrayList<>();
    private final List<String> notes = new ArrayList<>();
    public volatile boolean deep;
    public volatile long started, finished, scanned;

    public synchronized void begin(boolean deepMode) {
        items.clear();
        notes.clear();
        deep = deepMode;
        started = System.currentTimeMillis();
        finished = 0;
        scanned = 0;
    }

    public synchronized void add(RecoveredItem it) {
        it.id = items.size();
        items.add(it);
    }

    public synchronized int size() {
        return items.size();
    }

    public synchronized List<RecoveredItem> snapshot() {
        return new ArrayList<>(items);
    }

    public synchronized Map<Category, Integer> counts() {
        Map<Category, Integer> m = new EnumMap<>(Category.class);
        for (RecoveredItem it : items) m.merge(it.category, 1, Integer::sum);
        return m;
    }

    public synchronized void note(String n) {
        if (notes.size() < 40) notes.add(n);
    }

    public synchronized List<String> notes() {
        return new ArrayList<>(notes);
    }

    public synchronized void finish(long filesScanned) {
        scanned = filesScanned;
        finished = System.currentTimeMillis();
    }
}
