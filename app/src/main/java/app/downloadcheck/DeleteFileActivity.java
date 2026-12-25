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
            showMessage(getString(R.string.stale));
            finish();
            return;
        }
        String path = BidiFormatter.getInstance().unicodeWrap(target.path);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(getString(R.string.confirm_delete))
                .setMessage(path + "\n\n" + getString(R.string.permanent))
                .setNegativeButton(getString(R.string.cancel), (view, which) -> finish())
                .setPositiveButton(getString(R.string.delete), (view, which) -> worker.execute(() -> delete(id)))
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
                message = getString(R.string.stale);
            } else if (!Environment.isExternalStorageManager()) {
                message = getString(R.string.settings_files);
            } else {
                File root = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                        .getCanonicalFile();
                FileRemoval.delete(root, target, () -> history.deleteTarget(id) != null);
                history.markDeleted(id);
                DownloadService.historyRevision.incrementAndGet();
                DownloadService.dismissDetection(this, id);
                message = getString(R.string.deleted);
            }
        } catch (NoSuchFileException exception) {
            message = getString(R.string.missing);
        } catch (FileRemoval.FileChanged exception) {
            message = getString(R.string.changed);
        } catch (IOException | SecurityException exception) {
            message = getString(R.string.delete_failed);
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
