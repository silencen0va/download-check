package app.downloadcheck;

import android.app.Activity;
import android.app.AlertDialog;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.text.BidiFormatter;
import android.widget.Toast;

import java.io.File;
import java.io.IOException;
import java.nio.file.NoSuchFileException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class DeleteFileActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        long id;
        try {
            Uri data = getIntent().getData();
            id = data == null ? 0 : Long.parseLong(data.getSchemeSpecificPart());
        } catch (NumberFormatException exception) {
            finish();
            return;
        }
        if (id <= 0) {
            finish();
            return;
        }
        worker.execute(() -> {
            try (History history = new History(this)) {
                History.DeleteTarget target = history.deleteTarget(id);
                runOnUiThread(() -> confirm(id, target));
            }
        });
    }

    private void confirm(long id, History.DeleteTarget target) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (target == null) {
            showMessage("Отчёт устарел");
            finish();
            return;
        }
        String path = BidiFormatter.getInstance().unicodeWrap(target.path);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Удалить файл?")
                .setMessage(path + "\n\nФайл будет удалён навсегда.")
                .setNegativeButton("Отмена", (view, which) -> finish())
                .setPositiveButton("Удалить", (view, which) -> worker.execute(() -> delete(id)))
                .setOnCancelListener(view -> finish())
                .create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setAllCaps(false);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setAllCaps(false);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(0xffffae9e);
    }

    private void delete(long id) {
        String message;
        try (History history = new History(this)) {
            History.DeleteTarget target = history.deleteTarget(id);
            if (target == null) {
                message = "Отчёт устарел";
            } else if (!Environment.isExternalStorageManager()) {
                message = "Разрешите доступ к файлам в настройках Android";
            } else {
                File root = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                        .getCanonicalFile();
                FileRemoval.delete(root, target, () -> history.deleteTarget(id) != null);
                history.markDeleted(id);
                DownloadService.historyRevision.incrementAndGet();
                DownloadService.dismissDetection(this, id);
                message = "Файл удалён";
            }
        } catch (NoSuchFileException exception) {
            message = "Файла уже нет в папке «Загрузки»";
        } catch (FileRemoval.FileChanged exception) {
            message = "Файл изменился после проверки";
        } catch (IOException | SecurityException exception) {
            message = "Не удалось удалить файл";
        }
        String result = message;
        runOnUiThread(() -> {
            showMessage(result);
            finish();
        });
    }

    private void showMessage(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    @Override protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }
}
