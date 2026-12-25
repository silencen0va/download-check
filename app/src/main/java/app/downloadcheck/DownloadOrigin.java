package app.downloadcheck;

import android.content.ContentResolver;
import android.database.Cursor;
import android.database.sqlite.SQLiteException;
import android.os.Bundle;
import android.provider.MediaStore;

import java.io.File;

final class DownloadOrigin {
    static boolean isPending(ContentResolver resolver, File file) {
        Bundle query = new Bundle();
        query.putString(ContentResolver.QUERY_ARG_SQL_SELECTION, MediaStore.MediaColumns.DATA + "=?");
        query.putStringArray(ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS, new String[] { file.getAbsolutePath() });
        query.putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_ONLY);
        try (Cursor row = resolver.query(MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY),
                new String[] { MediaStore.MediaColumns._ID, MediaStore.MediaColumns.IS_PENDING }, query, null)) {
            return row != null && row.moveToFirst() && row.getInt(1) == 1;
        } catch (IllegalArgumentException | SecurityException | SQLiteException | UnsupportedOperationException exception) {
            return false;
        }
    }

    static String host(ContentResolver resolver, File file, DownloadDirectory.Stamp stamp) {
        String[] projection = { MediaStore.Downloads.DOWNLOAD_URI, MediaStore.MediaColumns.SIZE,
                MediaStore.MediaColumns.DATE_MODIFIED };
        String selection = MediaStore.MediaColumns.DATA + "=? AND " + MediaStore.MediaColumns.IS_PENDING + "=0";
        try (Cursor row = resolver.query(MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY),
                projection, selection, new String[] { file.getAbsolutePath() }, null)) {
            if (row != null && row.moveToFirst() && !row.isNull(1) && !row.isNull(2)
                    && row.getLong(1) == stamp.size && row.getLong(2) == stamp.modified / 1_000) {
                return SiteExceptions.host(row.getString(0));
            }
        } catch (IllegalArgumentException | SecurityException | SQLiteException exception) {
        }
        return "";
    }
}
