package app.downloadcheck;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Process;
import android.provider.OpenableColumns;
import android.widget.Toast;

import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class ShareActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private AlertDialog dialog;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        Intent intent = getIntent();
        Object stream = intent.getParcelableExtra(Intent.EXTRA_STREAM);
        if (!Intent.ACTION_SEND.equals(intent.getAction()) || !(stream instanceof Uri)) {
            fail(R.string.share_file);
            return;
        }
        Uri uri = (Uri) stream;
        if (!"content".equals(uri.getScheme()) || checkUriPermission(uri, Process.myPid(), Process.myUid(),
                Intent.FLAG_GRANT_READ_URI_PERMISSION) != PackageManager.PERMISSION_GRANTED) {
            fail(R.string.share_failed);
            return;
        }
        if (!ApiKey.isSaved(this)) {
            startActivity(new Intent(this, MainActivity.class));
            fail(R.string.need_key);
            return;
        }
        dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.share_title)
                .setMessage(R.string.share_privacy)
                .setNegativeButton(R.string.cancel, (d, which) -> finish())
                .setPositiveButton(R.string.check_file, null)
                .setOnCancelListener(d -> finish())
                .show();
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setAllCaps(false);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setAllCaps(false);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            view.setEnabled(false);
            dialog.setMessage(getString(R.string.hashing));
            worker.execute(() -> read(uri));
        });
    }

    private void read(Uri uri) {
        try {
            String name = displayName(uri);
            String hash;
            try (InputStream stream = getContentResolver().openInputStream(uri)) {
                if (stream == null) {
                    throw new IOException("Unreadable stream");
                }
                hash = VirusTotal.sha256(stream);
            }
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) {
                    return;
                }
                try {
                    DownloadService.enqueue(this, hash, name, History.Manual.SHARE);
                    startActivity(new Intent(this, MainActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
                    finish();
                } catch (IllegalStateException | SecurityException exception) {
                    fail(R.string.share_failed);
                }
            });
        } catch (IOException | RuntimeException exception) {
            runOnUiThread(() -> fail(R.string.share_failed));
        }
    }

    private String displayName(Uri uri) {
        try (Cursor cursor = getContentResolver().query(uri, new String[] {OpenableColumns.DISPLAY_NAME},
                null, null, null)) {
            if (cursor != null && cursor.moveToFirst() && !cursor.isNull(0)) {
                String name = cursor.getString(0).replaceAll("[\\p{Cntrl}/\\\\]", " ").trim();
                if (!name.isEmpty()) {
                    return name.substring(0, Math.min(255, name.length()));
                }
            }
        } catch (RuntimeException ignored) {
        }
        return getString(R.string.shared_file);
    }

    private void fail(int message) {
        if (!isDestroyed() && !isFinishing()) {
            Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            finish();
        }
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        if (dialog != null) {
            dialog.dismiss();
        }
        super.onDestroy();
    }
}
