package app.downloadcheck;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;

import org.json.JSONException;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

final class UpdateDialog {
    private final Activity activity;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private AlertDialog dialog;
    private AppUpdate awaitingPermission;
    private Future<?> task;

    UpdateDialog(Activity activity) {
        this.activity = activity;
    }

    void check() {
        String current = AppUpdate.installed(activity).versionName;
        AlertDialog window = new AlertDialog.Builder(activity)
                .setTitle("Download Check " + current)
                .setMessage(activity.getString(R.string.checking_updates))
                .setNegativeButton(activity.getString(R.string.close), null)
                .setPositiveButton(activity.getString(R.string.update), null)
                .show();
        dialog = window;
        window.setOnDismissListener(ignored -> {
            if (dialog == window) {
                task.cancel(true);
                awaitingPermission = null;
                dialog = null;
            }
        });
        window.getButton(AlertDialog.BUTTON_NEGATIVE).setAllCaps(false);
        window.getButton(AlertDialog.BUTTON_POSITIVE).setAllCaps(false);
        window.getButton(AlertDialog.BUTTON_POSITIVE).setVisibility(View.GONE);
        task = worker.submit(() -> {
            try {
                AppUpdate update = AppUpdate.latest(current);
                if (update == null) {
                    show(window, activity.getString(R.string.latest), null, null);
                } else {
                    show(window, activity.getString(R.string.update_offer, update.version),
                            activity.getString(R.string.update), () -> requestInstall(update));
                }
            } catch (IOException exception) {
                retry(window, activity.getString(R.string.github_error));
            } catch (JSONException exception) {
                retry(window, activity.getString(R.string.update_missing));
            }
        });
    }

    private void requestInstall(AppUpdate update) {
        if (activity.getPackageManager().canRequestPackageInstalls()) {
            install(update);
            return;
        }
        show(dialog, activity.getString(R.string.install_access), activity.getString(R.string.settings), () -> {
            awaitingPermission = update;
            try {
                activity.startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.fromParts("package", activity.getPackageName(), null)));
            } catch (ActivityNotFoundException | SecurityException exception) {
                awaitingPermission = null;
                show(dialog, activity.getString(R.string.settings_failed), null, null);
            }
        });
    }

    void resume() {
        if (awaitingPermission != null) {
            AppUpdate update = awaitingPermission;
            awaitingPermission = null;
            requestInstall(update);
        }
    }

    private void install(AppUpdate update) {
        AlertDialog window = dialog;
        show(window, activity.getString(R.string.preparing, update.version), null, null);
        task = worker.submit(() -> {
            try {
                update.install(activity.getApplicationContext());
                activity.runOnUiThread(window::dismiss);
            } catch (SecurityException exception) {
                retry(window, activity.getString(R.string.verify_error));
            } catch (IOException | RuntimeException exception) {
                retry(window, activity.getString(R.string.update_failed));
            }
        });
    }

    private void retry(AlertDialog window, String message) {
        show(window, message, activity.getString(R.string.retry), () -> {
            window.dismiss();
            check();
        });
    }

    private void show(AlertDialog window, String message, String action, Runnable click) {
        activity.runOnUiThread(() -> {
            if (window != dialog || !window.isShowing()) {
                return;
            }
            window.setMessage(message);
            Button button = window.getButton(AlertDialog.BUTTON_POSITIVE);
            button.setVisibility(click == null ? View.GONE : View.VISIBLE);
            button.setText(action);
            button.setOnClickListener(click == null ? null : view -> click.run());
        });
    }

    void close() {
        if (dialog != null) {
            dialog.dismiss();
        }
        worker.shutdownNow();
    }
}
