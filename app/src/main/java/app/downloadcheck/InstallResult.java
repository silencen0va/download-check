package app.downloadcheck;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.os.Build;
import android.widget.Toast;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;

public final class InstallResult extends BroadcastReceiver {
    static void install(Context context, File apk) throws IOException {
        PackageInstaller installer = context.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(context.getPackageName());
        if (Build.VERSION.SDK_INT >= 31) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED);
        }
        int id = installer.createSession(params);
        try (PackageInstaller.Session session = installer.openSession(id)) {
            try (OutputStream output = session.openWrite("base.apk", 0, apk.length())) {
                Files.copy(apk.toPath(), output);
                session.fsync(output);
            }
            int flags = Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0;
            PendingIntent result = PendingIntent.getBroadcast(context, id,
                    new Intent(context, InstallResult.class), flags);
            session.commit(result.getIntentSender());
        } catch (IOException | RuntimeException failure) {
            installer.abandonSession(id);
            throw failure;
        }
    }

    @Override public void onReceive(Context context, Intent result) {
        int status = result.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        if (status == PackageInstaller.STATUS_SUCCESS) {
            return;
        }
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = result.getParcelableExtra(Intent.EXTRA_INTENT);
            if (confirm != null) {
                try {
                    context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                    return;
                } catch (android.content.ActivityNotFoundException | SecurityException ignored) {
                    status = PackageInstaller.STATUS_FAILURE;
                }
            }
        }
        String message = status == PackageInstaller.STATUS_FAILURE_ABORTED
                ? context.getString(R.string.cancelled) : context.getString(R.string.install_failed);
        Toast.makeText(context, message, Toast.LENGTH_LONG).show();
    }
}
