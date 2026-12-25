package app.downloadcheck;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

final class History extends SQLiteOpenHelper {
    static final class Submission {
        final String hash;
        final String analysisId;
        final long sentAt;

        Submission(String hash, String analysisId, long sentAt) {
            this.hash = hash;
            this.analysisId = analysisId;
            this.sentAt = sentAt;
        }
    }

    static final class Entry {
        final String path;
        final VirusTotal.Report report;
        final long checkedAt;
        final boolean deleted;
        final String sourceHost;
        final String skippedFormat;

        Entry(String path, VirusTotal.Report report, long checkedAt, boolean deleted, String sourceHost,
              String skippedFormat) {
            this.path = path;
            this.report = report;
            this.checkedAt = checkedAt;
            this.deleted = deleted;
            this.sourceHost = sourceHost;
            this.skippedFormat = skippedFormat;
        }
    }

    static final class DeleteTarget {
        final String path;
        final String hash;
        final DownloadDirectory.Stamp stamp;

        DeleteTarget(String path, String hash, DownloadDirectory.Stamp stamp) {
            this.path = path;
            this.hash = hash;
            this.stamp = stamp;
        }
    }

    History(Context context) {
        super(context, "downloads.db", null, 5);
    }

    @Override public void onCreate(SQLiteDatabase database) {
        database.execSQL("CREATE TABLE observed (path TEXT PRIMARY KEY, size INTEGER, modified INTEGER)");
        database.execSQL("CREATE TABLE history (id INTEGER PRIMARY KEY, path TEXT, checked INTEGER, "
                + "hash TEXT, verdict TEXT, malicious INTEGER, suspicious INTEGER, evaluated INTEGER, "
                + "size INTEGER, modified INTEGER, deleted INTEGER NOT NULL DEFAULT 0, source_host TEXT, skipped_format TEXT)");
        database.execSQL("CREATE TABLE state (name TEXT PRIMARY KEY, value INTEGER)");
        createSubmissions(database);
    }

    @Override public void onUpgrade(SQLiteDatabase database, int oldVersion, int newVersion) {
        if (oldVersion == 1) {
            createSubmissions(database);
        }
        if (oldVersion < 3) {
            database.execSQL("ALTER TABLE history ADD COLUMN size INTEGER");
            database.execSQL("ALTER TABLE history ADD COLUMN modified INTEGER");
            database.execSQL("ALTER TABLE history ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0");
        }
        if (oldVersion < 4) {
            database.execSQL("ALTER TABLE history ADD COLUMN source_host TEXT");
        }
        if (oldVersion < 5) {
            database.execSQL("ALTER TABLE history ADD COLUMN skipped_format TEXT");
        }
    }

    private void createSubmissions(SQLiteDatabase database) {
        database.execSQL("CREATE TABLE submissions (path TEXT PRIMARY KEY, size INTEGER, modified INTEGER, "
                + "hash TEXT, analysis TEXT, sent INTEGER)");
    }

    Map<String, DownloadDirectory.Stamp> observedFiles() {
        Map<String, DownloadDirectory.Stamp> files = new HashMap<>();
        try (Cursor rows = getReadableDatabase().rawQuery("SELECT path, size, modified FROM observed", null)) {
            while (rows.moveToNext()) {
                files.put(rows.getString(0), new DownloadDirectory.Stamp(rows.getLong(1), rows.getLong(2)));
            }
        }
        return files;
    }

    boolean hasBaseline() {
        try (Cursor rows = getReadableDatabase().rawQuery("SELECT 1 FROM state WHERE name = 'baseline'", null)) {
            return rows.moveToFirst();
        }
    }

    void saveBaseline(Map<String, DownloadDirectory.Stamp> files) {
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            for (Map.Entry<String, DownloadDirectory.Stamp> entry : files.entrySet()) {
                saveObserved(database, entry.getKey(), entry.getValue());
            }
            database.execSQL("INSERT INTO state (name, value) VALUES ('baseline', 1)");
            database.setTransactionSuccessful();
        } finally {
            database.endTransaction();
        }
    }

    long record(String path, DownloadDirectory.Stamp stamp, VirusTotal.Report report, String sourceHost,
                String skippedFormat) {
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            saveObserved(database, path, stamp);
            database.delete("submissions", "path=?", new String[] {path});
            ContentValues fields = new ContentValues();
            fields.put("path", path);
            fields.put("checked", System.currentTimeMillis());
            fields.put("hash", report.hash);
            fields.put("verdict", report.verdict);
            fields.put("malicious", report.malicious);
            fields.put("suspicious", report.suspicious);
            fields.put("evaluated", report.evaluated);
            fields.put("size", stamp.size);
            fields.put("modified", stamp.modified);
            fields.put("source_host", sourceHost);
            fields.put("skipped_format", skippedFormat);
            long id = database.insertOrThrow("history", null, fields);
            database.execSQL("DELETE FROM history WHERE id < (SELECT id FROM history "
                    + "ORDER BY id DESC LIMIT 1 OFFSET 99)");
            database.setTransactionSuccessful();
            return id;
        } finally {
            database.endTransaction();
        }
    }

    void forgetMissing(List<String> paths) {
        if (paths.isEmpty()) {
            return;
        }
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            for (String path : paths) {
                database.delete("observed", "path=?", new String[] {path});
                database.delete("submissions", "path=?", new String[] {path});
            }
            database.setTransactionSuccessful();
        } finally {
            database.endTransaction();
        }
    }

    Submission submission(String path, DownloadDirectory.Stamp stamp) {
        try (Cursor row = getReadableDatabase().rawQuery("SELECT hash, analysis, sent FROM submissions "
                + "WHERE path=? AND size=? AND modified=?", new String[] {
                    path, Long.toString(stamp.size), Long.toString(stamp.modified)
                })) {
            return row.moveToFirst() ? new Submission(row.getString(0), row.getString(1), row.getLong(2)) : null;
        }
    }

    void saveSubmission(String path, DownloadDirectory.Stamp stamp, Submission submission) {
        ContentValues fields = new ContentValues();
        fields.put("path", path);
        fields.put("size", stamp.size);
        fields.put("modified", stamp.modified);
        fields.put("hash", submission.hash);
        fields.put("analysis", submission.analysisId);
        fields.put("sent", submission.sentAt);
        getWritableDatabase().replaceOrThrow("submissions", null, fields);
    }

    void deleteSubmission(String path) {
        getWritableDatabase().delete("submissions", "path=?", new String[] {path});
    }

    DeleteTarget deleteTarget(long id) {
        try (Cursor row = getReadableDatabase().rawQuery(
                "SELECT path, hash, size, modified FROM history AS result "
                        + "WHERE id=? AND malicious>0 AND deleted=0 AND size IS NOT NULL AND modified IS NOT NULL "
                        + "AND NOT EXISTS (SELECT 1 FROM history AS newer "
                        + "WHERE newer.path=result.path AND newer.id>result.id)", new String[] {Long.toString(id)})) {
            return row.moveToFirst() ? new DeleteTarget(row.getString(0), row.getString(1),
                    new DownloadDirectory.Stamp(row.getLong(2), row.getLong(3))) : null;
        }
    }

    void markDeleted(long id) {
        ContentValues values = new ContentValues();
        values.put("deleted", 1);
        getWritableDatabase().update("history", values, "id=?", new String[] {Long.toString(id)});
    }

    List<Entry> recent() {
        List<Entry> result = new ArrayList<>();
        try (Cursor rows = getReadableDatabase().rawQuery(
                "SELECT path, checked, hash, verdict, malicious, suspicious, evaluated, deleted, source_host, skipped_format "
                        + "FROM history ORDER BY id DESC LIMIT 50", null)) {
            while (rows.moveToNext()) {
                VirusTotal.Report report = new VirusTotal.Report(rows.getString(2), rows.getString(3),
                        rows.getInt(4), rows.getInt(5), rows.getInt(6));
                result.add(new Entry(rows.getString(0), report, rows.getLong(1), rows.getInt(7) != 0,
                        rows.getString(8), rows.getString(9)));
            }
        }
        return result;
    }

    private void saveObserved(SQLiteDatabase database, String path, DownloadDirectory.Stamp stamp) {
        ContentValues fields = new ContentValues();
        fields.put("path", path);
        fields.put("size", stamp.size);
        fields.put("modified", stamp.modified);
        database.replaceOrThrow("observed", null, fields);
    }
}
