package app.downloadcheck;

import android.content.ContentResolver;
import android.database.Cursor;
import android.database.sqlite.SQLiteException;
import android.provider.MediaStore;

import java.io.File;

final class DownloadOrigin {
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
