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
                .setMessage("Ищем обновления…")
                .setNegativeButton("Закрыть", null)
                .setPositiveButton("Обновить", null)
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
                    show(window, "У вас последняя версия.", null, null);
                } else {
                    show(window, "Доступна версия " + update.version + ". Приложение само загрузит обновление с GitHub.",
                            "Обновить", () -> requestInstall(update));
                }
            } catch (IOException exception) {
                retry(window, "Не удалось связаться с GitHub. Проверьте подключение к интернету.");
            } catch (JSONException exception) {
                retry(window, "Файл обновления пока недоступен.");
            }
        });
    }

    private void requestInstall(AppUpdate update) {
        if (activity.getPackageManager().canRequestPackageInstalls()) {
            install(update);
            return;
        }
        show(dialog, "Разрешите установку приложений из этого источника в настройках Android. "
                + "Затем вернитесь сюда для обновления.", "В настройки", () -> {
            awaitingPermission = update;
            try {
                activity.startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.fromParts("package", activity.getPackageName(), null)));
            } catch (ActivityNotFoundException | SecurityException exception) {
                awaitingPermission = null;
                show(dialog, "Не удалось открыть настройки установки приложений.", null, null);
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
        show(window, "Загружаем и проверяем версию " + update.version + "…", null, null);
        task = worker.submit(() -> {
            try {
                update.install(activity.getApplicationContext());
                activity.runOnUiThread(window::dismiss);
            } catch (SecurityException exception) {
                retry(window, "Проверка обновления не прошла. Установка остановлена.");
            } catch (IOException | RuntimeException exception) {
                retry(window, "Не удалось загрузить или установить обновление.");
            }
        });
    }

    private void retry(AlertDialog window, String message) {
        show(window, message, "Повторить", () -> {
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
