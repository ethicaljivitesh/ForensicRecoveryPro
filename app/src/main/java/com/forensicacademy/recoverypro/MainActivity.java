package com.forensicacademy.recoverypro;

import android.app.KeyguardManager;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.View;
import android.widget.CheckBox;
import android.widget.RadioButton;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;

public class MainActivity extends BaseActivity {
    private View root;
    private TextView tvPerm, tvSecurity, tvFooter;
    private RadioButton rbDeep;
    private CheckBox cbAuto, cbPhoto, cbVideo, cbAudio, cbDoc, cbOther, cbSms, cbContacts, cbCalls;

    private final ActivityResultLauncher<Intent> authLauncher = registerForActivityResult(
            new ActivityResultContracts.StartActivityForResult(), r -> {
                if (r.getResultCode() == RESULT_OK) {
                    Session.authenticated = true;
                    root.setVisibility(View.VISIBLE);
                } else {
                    finishAffinity();
                }
            });

    private final ActivityResultLauncher<String[]> permLauncher = registerForActivityResult(
            new ActivityResultContracts.RequestMultiplePermissions(), r -> {
                refresh();
                askAllFiles();
            });

    private final ActivityResultLauncher<Intent> allFilesLauncher = registerForActivityResult(
            new ActivityResultContracts.StartActivityForResult(), r -> refresh());

    private final ActivityResultLauncher<String[]> openDoc = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri != null) showEncrypted(uri);
            });

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        root = findViewById(R.id.root);
        tvPerm = findViewById(R.id.tvPerm);
        tvSecurity = findViewById(R.id.tvSecurity);
        tvFooter = findViewById(R.id.tvFooter);
        rbDeep = findViewById(R.id.rbDeep);
        cbAuto = findViewById(R.id.cbAuto);
        cbPhoto = findViewById(R.id.cbPhoto);
        cbVideo = findViewById(R.id.cbVideo);
        cbAudio = findViewById(R.id.cbAudio);
        cbDoc = findViewById(R.id.cbDoc);
        cbOther = findViewById(R.id.cbOther);
        cbSms = findViewById(R.id.cbSms);
        cbContacts = findViewById(R.id.cbContacts);
        cbCalls = findViewById(R.id.cbCalls);

        SecurityGuard.Status st = Session.status;
        if (st == null || st.hostile()) {          // launched without passing the splash guard
            finishAffinity();
            return;
        }
        tvSecurity.setText(st.summary());
        String cert = st.certSha256.length() > 16 ? st.certSha256.substring(0, 16) + "…" : st.certSha256;
        tvFooter.setText(Const.TEAM + "  |  v" + Const.VERSION + "\nOffline tool - no INTERNET permission - evidence never leaves this phone\nSigning cert SHA-256: " + cert);

        findViewById(R.id.btnPerm).setOnClickListener(v -> {
            String[] miss = PermissionHelper.missingRuntime(this);
            if (miss.length > 0) permLauncher.launch(miss);
            else askAllFiles();
        });
        findViewById(R.id.btnStart).setOnClickListener(v -> startScan());
        findViewById(R.id.btnReport).setOnClickListener(v -> openDoc.launch(new String[]{"*/*"}));

        // Device-credential gate (PIN / pattern / password / biometric) once per app launch.
        if (!Session.authenticated) {
            KeyguardManager km = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
            Intent i = (km != null && km.isDeviceSecure())
                    ? km.createConfirmDeviceCredentialIntent(Const.TOOL, "Unlock to open the forensic workspace") : null;
            if (i != null) {
                root.setVisibility(View.INVISIBLE);
                authLauncher.launch(i);
            } else {
                Session.authenticated = true;
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    private void refresh() {
        if (tvPerm != null) tvPerm.setText(PermissionHelper.status(this));
    }

    private void askAllFiles() {
        if (Build.VERSION.SDK_INT >= 30 && !Environment.isExternalStorageManager()) {
            new MaterialAlertDialogBuilder(this)
                    .setTitle("All-files access")
                    .setMessage("Deep scan must read hidden and trash folders on shared storage. Android needs you to switch on \"Allow access to manage all files\" for this app on the next screen.")
                    .setPositiveButton("Open settings", (d, w) -> {
                        try {
                            allFilesLauncher.launch(PermissionHelper.allFilesIntent(this));
                        } catch (ActivityNotFoundException e) {
                            allFilesLauncher.launch(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
                        }
                    })
                    .setNegativeButton("Later", null)
                    .show();
        }
    }

    private void startScan() {
        EnumSet<Category> en = EnumSet.noneOf(Category.class);
        if (cbPhoto.isChecked()) en.add(Category.PHOTO);
        if (cbVideo.isChecked()) en.add(Category.VIDEO);
        if (cbAudio.isChecked()) en.add(Category.AUDIO);
        if (cbDoc.isChecked()) en.add(Category.DOCUMENT);
        if (cbOther.isChecked()) en.add(Category.OTHER);
        if (cbSms.isChecked()) en.add(Category.SMS);
        if (cbContacts.isChecked()) en.add(Category.CONTACT);
        if (cbCalls.isChecked()) en.add(Category.CALL);
        if (en.isEmpty()) {
            Toast.makeText(this, "Select at least one item to recover", Toast.LENGTH_SHORT).show();
            return;
        }
        boolean wantFiles = en.contains(Category.PHOTO) || en.contains(Category.VIDEO) || en.contains(Category.AUDIO)
                || en.contains(Category.DOCUMENT) || en.contains(Category.OTHER);
        if (wantFiles && !PermissionHelper.hasStorage(this)) {
            Toast.makeText(this, "Grant storage permissions first", Toast.LENGTH_LONG).show();
            findViewById(R.id.btnPerm).performClick();
            return;
        }
        if (rbDeep.isChecked() && wantFiles && !PermissionHelper.hasAllFiles(this)) {
            Toast.makeText(this, "Deep scan works best with All-files access", Toast.LENGTH_LONG).show();
        }
        Session.autoRecover = cbAuto.isChecked();
        Session.deep = rbDeep.isChecked();
        Session.enabled = en;
        startActivity(new Intent(this, ScanActivity.class));
    }

    private void showEncrypted(Uri uri) {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new IllegalStateException();
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
            String text = new String(CryptoVault.decrypt(bo.toByteArray()), StandardCharsets.UTF_8);
            showText("Encrypted report", text);
        } catch (Throwable t) {
            Toast.makeText(this, "Cannot open: not a valid report for this device/app install", Toast.LENGTH_LONG).show();
        }
    }
}
