package com.forensicacademy.recoverypro;

import android.Manifest;
import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.provider.CallLog;
import android.provider.ContactsContract;
import android.provider.Telephony;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * SMS / contacts / call-log acquisition through the official content providers, plus
 * forensic indicators of deletion that the providers still expose
 * (deleted flag on raw contacts, DeletedContacts table, thread-snippet remnants, row-ID gaps).
 */
final class TelephonyScanner {
    private TelephonyScanner() {}

    private static RecoveredItem rec(Category c, String name, String text, long when, String source, int conf, String detail) {
        RecoveredItem it = new RecoveredItem();
        it.category = c;
        it.name = name;
        it.recordText = text;
        it.modified = when;
        it.source = source;
        it.confidence = conf;
        it.detail = detail;
        return it;
    }

    // ------------------------------------------------------------------ SMS
    static void scanSms(Context ctx, ScanEngine eng) {
        if (!PermissionHelper.has(ctx, Manifest.permission.READ_SMS)) {
            eng.note("SMS skipped: READ_SMS permission not granted (on Android 13+ sideloaded apps: App info > menu > Allow restricted settings).");
            return;
        }
        ContentResolver cr = ctx.getContentResolver();
        List<Long> ids = new ArrayList<>();
        Map<Long, List<String>> bodiesByThread = new HashMap<>();
        String[] proj = {Telephony.Sms._ID, Telephony.Sms.ADDRESS, Telephony.Sms.BODY, Telephony.Sms.DATE,
                Telephony.Sms.TYPE, Telephony.Sms.THREAD_ID};
        try (Cursor c = cr.query(Telephony.Sms.CONTENT_URI, proj, null, null, "date DESC")) {
            if (c != null) {
                while (c.moveToNext() && !eng.isCancelled()) {
                    long id = c.getLong(0);
                    String addr = c.getString(1);
                    String body = c.getString(2);
                    long date = c.getLong(3);
                    int type = c.getInt(4);
                    long tid = c.getLong(5);
                    ids.add(id);
                    bodiesByThread.computeIfAbsent(tid, k -> new ArrayList<>()).add(body == null ? "" : body);
                    boolean unsent = type == 3 || type == 4 || type == 5 || type == 6;
                    eng.addItem(rec(Category.SMS, (addr == null ? "Unknown" : addr) + "  [" + smsType(type) + "]",
                            body, date,
                            unsent ? "SMS provider - draft / failed / unsent message" : "SMS provider (present in database)",
                            100, "Thread " + tid + ", row _id " + id));
                    eng.tick("Reading SMS", addr);
                }
            }
        } catch (Throwable t) {
            eng.note("SMS read error: " + t.getClass().getSimpleName());
        }

        // Conversation snippets can outlive the deleted message they came from.
        try {
            Uri tu = Telephony.Threads.CONTENT_URI.buildUpon().appendQueryParameter("simple", "true").build();
            try (Cursor c = cr.query(tu, new String[]{"_id", "snippet", "date"}, null, null, null)) {
                if (c != null) {
                    while (c.moveToNext() && !eng.isCancelled()) {
                        long tid = c.getLong(0);
                        String snip = c.getString(1);
                        if (snip == null || snip.trim().isEmpty()) continue;
                        boolean found = false;
                        List<String> bl = bodiesByThread.get(tid);
                        if (bl != null) for (String b : bl) if (b.contains(snip) || snip.contains(b)) { found = true; break; }
                        if (!found) {
                            eng.addItem(rec(Category.SMS, "Thread " + tid + "  [snippet remnant]", snip, c.getLong(2),
                                    "Conversation snippet - no matching message left in SMS table", 50,
                                    "Possible deleted SMS (or an MMS subject). Snippet text survived deletion."));
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        String gap = gaps(ids);
        if (gap != null) {
            eng.addItem(rec(Category.SMS, "Deleted-row indicator (SMS table)", gap, System.currentTimeMillis(),
                    "Row-ID sequence analysis", 70,
                    "Indicator only. Content of purged rows cannot be rebuilt without root / raw database access."));
        }
    }

    private static String smsType(int t) {
        switch (t) {
            case 1: return "Inbox";
            case 2: return "Sent";
            case 3: return "Draft";
            case 4: return "Outbox";
            case 5: return "Failed";
            case 6: return "Queued";
            default: return "Type " + t;
        }
    }

    // ------------------------------------------------------------------ Contacts
    static void scanContacts(Context ctx, ScanEngine eng) {
        if (!PermissionHelper.has(ctx, Manifest.permission.READ_CONTACTS)) {
            eng.note("Contacts skipped: READ_CONTACTS permission not granted.");
            return;
        }
        ContentResolver cr = ctx.getContentResolver();
        Map<Long, List<String>> data = new HashMap<>();
        try (Cursor c = cr.query(ContactsContract.Data.CONTENT_URI,
                new String[]{ContactsContract.Data.RAW_CONTACT_ID, ContactsContract.Data.DATA1},
                ContactsContract.Data.MIMETYPE + " IN (?,?)",
                new String[]{ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE,
                        ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE}, null)) {
            if (c != null) while (c.moveToNext()) {
                String v = c.getString(1);
                if (v != null) data.computeIfAbsent(c.getLong(0), k -> new ArrayList<>()).add(v);
            }
        } catch (Throwable ignored) {
        }

        try (Cursor c = cr.query(ContactsContract.RawContacts.CONTENT_URI,
                new String[]{ContactsContract.RawContacts._ID, ContactsContract.RawContacts.DISPLAY_NAME_PRIMARY,
                        ContactsContract.RawContacts.DELETED, ContactsContract.RawContacts.ACCOUNT_TYPE,
                        ContactsContract.RawContacts.ACCOUNT_NAME}, null, null, null)) {
            if (c != null) {
                while (c.moveToNext() && !eng.isCancelled()) {
                    long id = c.getLong(0);
                    String name = c.getString(1);
                    boolean deleted = c.getInt(2) == 1;
                    String acct = c.getString(3) + " / " + c.getString(4);
                    List<String> vals = data.get(id);
                    String text = vals == null ? "(no phone / e-mail data available)" : String.join("; ", vals);
                    eng.addItem(rec(Category.CONTACT, (name == null || name.isEmpty() ? "(no name)" : name) + (deleted ? "  [DELETED]" : ""),
                            text, 0,
                            deleted ? "Contacts provider - raw contact flagged deleted, not yet purged" : "Contacts provider (present)",
                            deleted ? 85 : 100, "Account: " + acct + ", raw_contact_id " + id));
                    eng.tick("Reading contacts", name);
                }
            }
        } catch (Throwable t) {
            eng.note("Contacts read error: " + t.getClass().getSimpleName());
        }

        // Tombstones kept by the provider for recently deleted contacts (id + time only).
        try (Cursor c = cr.query(ContactsContract.DeletedContacts.CONTENT_URI,
                new String[]{ContactsContract.DeletedContacts.CONTACT_ID, ContactsContract.DeletedContacts.CONTACT_DELETED_TIMESTAMP},
                null, null, null)) {
            if (c != null) while (c.moveToNext() && !eng.isCancelled()) {
                eng.addItem(rec(Category.CONTACT, "Deleted contact (id " + c.getLong(0) + ")",
                        "Name / numbers were wiped. Deletion time: " + Fmt.date(c.getLong(1)), c.getLong(1),
                        "Contacts provider tombstone (DeletedContacts)", 90,
                        "Proves a contact existed and was deleted; details need a backup or root DB carving."));
            }
        } catch (Throwable ignored) {
        }
    }

    // ------------------------------------------------------------------ Call logs
    static void scanCalls(Context ctx, ScanEngine eng) {
        if (!PermissionHelper.has(ctx, Manifest.permission.READ_CALL_LOG)) {
            eng.note("Call logs skipped: READ_CALL_LOG permission not granted (Android 13+ sideload: Allow restricted settings).");
            return;
        }
        List<Long> ids = new ArrayList<>();
        try (Cursor c = ctx.getContentResolver().query(CallLog.Calls.CONTENT_URI,
                new String[]{CallLog.Calls._ID, CallLog.Calls.NUMBER, CallLog.Calls.CACHED_NAME, CallLog.Calls.DATE,
                        CallLog.Calls.DURATION, CallLog.Calls.TYPE}, null, null, "date DESC")) {
            if (c != null) {
                while (c.moveToNext() && !eng.isCancelled()) {
                    long id = c.getLong(0);
                    String num = c.getString(1);
                    String nm = c.getString(2);
                    ids.add(id);
                    eng.addItem(rec(Category.CALL,
                            (nm != null && !nm.isEmpty() ? nm : (num == null || num.isEmpty() ? "Unknown" : num)) + "  [" + callType(c.getInt(5)) + "]",
                            "Number: " + num + " | Duration: " + c.getLong(4) + " s", c.getLong(3),
                            "Call-log provider (present)", 100, "Row _id " + id));
                    eng.tick("Reading call logs", num);
                }
            }
        } catch (Throwable t) {
            eng.note("Call log read error: " + t.getClass().getSimpleName());
        }
        String gap = gaps(ids);
        if (gap != null) {
            eng.addItem(rec(Category.CALL, "Deleted-row indicator (call log)", gap, System.currentTimeMillis(),
                    "Row-ID sequence analysis", 70, "Indicator only. Purged call entries cannot be rebuilt without root / raw DB access."));
        }
    }

    private static String callType(int t) {
        switch (t) {
            case 1: return "Incoming";
            case 2: return "Outgoing";
            case 3: return "Missed";
            case 4: return "Voicemail";
            case 5: return "Rejected";
            case 6: return "Blocked";
            default: return "Type " + t;
        }
    }

    /** Autoincrement IDs that are missing between min and max = rows that were deleted. */
    private static String gaps(List<Long> ids) {
        if (ids.size() < 2) return null;
        Collections.sort(ids);
        long min = ids.get(0), max = ids.get(ids.size() - 1);
        long missing = (max - min + 1) - ids.size();
        if (missing <= 0) return null;
        return missing + " row(s) are missing between _id " + min + " and " + max + " (" + ids.size() + " rows remain) - deleted / purged entries.";
    }
}
