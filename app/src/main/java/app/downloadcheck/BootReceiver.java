package app.downloadcheck;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Environment;

public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            return;
        }
        if (context.getSharedPreferences(DownloadService.SETTINGS, Context.MODE_PRIVATE)
                .getBoolean(DownloadService.ENABLED, false)
                && ApiKey.isSaved(context) && Environment.isExternalStorageManager()) {
            try {
                context.startForegroundService(new Intent(context, DownloadService.class));
            } catch (IllegalStateException | SecurityException ignored) {
                DownloadService.status = context.getString(R.string.boot_blocked);
            }
        }
    }
}
