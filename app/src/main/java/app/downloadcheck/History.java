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
        super(context, "downloads.db", null, 6);
    }

    @Override public void onCreate(SQLiteDatabase database) {
        database.execSQL("CREATE TABLE observed (path TEXT PRIMARY KEY, size INTEGER, modified INTEGER)");
        database.execSQL("CREATE TABLE history (id INTEGER PRIMARY KEY, path TEXT, checked INTEGER, "
                + "hash TEXT, verdict TEXT, malicious INTEGER, suspicious INTEGER, evaluated INTEGER, "
                + "size INTEGER, modified INTEGER, deleted INTEGER NOT NULL DEFAULT 0, source_host TEXT, skipped_format TEXT)");
        database.execSQL("CREATE TABLE state (name TEXT PRIMARY KEY, value INTEGER)");
        createSubmissions(database);
        addReports(database);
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
        if (oldVersion < 6) {
            addReports(database);
        }
    }

    private void addReports(SQLiteDatabase database) {
        database.execSQL("ALTER TABLE history ADD COLUMN analyzed INTEGER NOT NULL DEFAULT 0");
        database.execSQL("ALTER TABLE history ADD COLUMN engines TEXT NOT NULL DEFAULT ''");
        database.execSQL("ALTER TABLE history ADD COLUMN fetched INTEGER NOT NULL DEFAULT 0");
        database.execSQL("CREATE TABLE manual (hash TEXT PRIMARY KEY, name TEXT, rescan INTEGER, "
                + "analysis TEXT DEFAULT '', sent INTEGER DEFAULT 0, ready INTEGER DEFAULT 0)");
    }

    static final class Manual {
        static final int SHARE = 0;
        static final int RESCAN = 1;
        static final int REFRESH = 2;

        final String hash;
        final String name;
        final int operation;
        final String analysis;
        final long sent;
        final long ready;

        Manual(Cursor row) {
            hash = row.getString(0);
            name = row.getString(1);
            operation = row.getInt(2);
            analysis = row.getString(3);
            sent = row.getLong(4);
            ready = row.getLong(5);
        }
    }

    void enqueue(String hash, String name, int operation) {
        SQLiteDatabase db = getWritableDatabase();
        db.execSQL("INSERT INTO manual(hash,name,rescan) VALUES(?,?,?) "
                + "ON CONFLICT(hash) DO UPDATE SET rescan=excluded.rescan WHERE manual.rescan=0",
                new Object[] {hash, name, operation});
    }

    Manual nextManual() {
        try (Cursor row = getReadableDatabase().rawQuery("SELECT hash,name,rescan,analysis,sent,ready "
                + "FROM manual ORDER BY ready,rowid LIMIT 1", null)) {
            return row.moveToFirst() ? new Manual(row) : null;
        }
    }

    void awaitAnalysis(String hash, String id, long sent, long ready) {
        getWritableDatabase().execSQL("UPDATE manual SET analysis=?,sent=?,ready=? WHERE hash=?",
                new Object[] {id, sent, ready, hash});
    }

    VirusTotal.Report cached(String hash) {
        try (Cursor row = getReadableDatabase().rawQuery(
                "SELECT hash,verdict,malicious,suspicious,evaluated,analyzed,engines,fetched "
                        + "FROM history WHERE hash=? ORDER BY id DESC LIMIT 1", new String[] {hash})) {
            if (!row.moveToFirst()) {
                return null;
            }
            VirusTotal.Report report = readReport(row, 0);
            long age = System.currentTimeMillis() - report.fetchedAt;
            long ttl = "report".equals(report.verdict) ? 3600000L : 300000L;
            return age >= 0 && age < ttl && ("report".equals(report.verdict) || "unknown".equals(report.verdict))
                    ? report : null;
        }
    }

    private VirusTotal.Report readReport(Cursor row, int offset) {
        VirusTotal.Report report = new VirusTotal.Report(row.getString(offset), row.getString(offset + 1),
                row.getInt(offset + 2), row.getInt(offset + 3), row.getInt(offset + 4),
                row.getLong(offset + 5), row.getString(offset + 6));
        report.fetchedAt = row.getLong(offset + 7);
        return report;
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
            if (stamp == null) {
                database.delete("manual", "hash=?", new String[] {report.hash});
            } else {
                saveObserved(database, path, stamp);
                database.delete("submissions", "path=?", new String[] {path});
            }
            ContentValues fields = new ContentValues();
            fields.put("path", path);
            fields.put("checked", System.currentTimeMillis());
            fields.put("hash", report.hash);
            fields.put("verdict", report.verdict);
            fields.put("malicious", report.malicious);
            fields.put("suspicious", report.suspicious);
            fields.put("evaluated", report.evaluated);
            fields.put("analyzed", report.analyzedAt);
            fields.put("engines", report.engines);
            fields.put("fetched", report.fetchedAt);
            if (stamp != null) {
                fields.put("size", stamp.size);
                fields.put("modified", stamp.modified);
            }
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
                        + "WHERE id=? AND malicious>0 AND malicious+suspicious>=3 AND deleted=0 AND size IS NOT NULL AND modified IS NOT NULL "
                        + "AND NOT EXISTS (SELECT 1 FROM history AS newer "
                        + "WHERE (newer.path=result.path OR (newer.hash=result.hash AND newer.size IS NULL)) AND newer.id>result.id)", new String[] {Long.toString(id)})) {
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
                "SELECT path, checked, hash, verdict, malicious, suspicious, evaluated, analyzed, engines, fetched, deleted, source_host, skipped_format "
                        + "FROM history ORDER BY id DESC LIMIT 50", null)) {
            while (rows.moveToNext()) {
                result.add(new Entry(rows.getString(0), readReport(rows, 2), rows.getLong(1),
                        rows.getInt(10) != 0, rows.getString(11), rows.getString(12)));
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
