package com.trn.app;

import android.app.AlertDialog;
import android.content.DialogInterface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import mobile.Mobile;

/**
 * Настройки TRN: переключатель "Стать узлом TRN" с предупреждением.
 */
public class SettingsActivity extends AppCompatActivity {

    private Switch nodeSwitch;
    private TextView nodeSummary;
    /** Подавляет реакцию слушателя при программной установке переключателя. */
    private boolean suppressSwitchCallback = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_settings);

        nodeSwitch = findViewById(R.id.nodeSwitch);
        nodeSummary = findViewById(R.id.nodeSummary);
        Button backButton = findViewById(R.id.backButton);

        // Восстанавливаем реальное состояние из нативного слоя.
        nodeSwitch.setChecked(Mobile.nodeRunning());

        nodeSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (suppressSwitchCallback) {
                    return;
                }
                if (isChecked) {
                    showNodeWarning();
                } else {
                    stopNode();
                }
            }
        });

        backButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
    }

    private void setSwitchSilently(boolean checked) {
        suppressSwitchCallback = true;
        nodeSwitch.setChecked(checked);
        suppressSwitchCallback = false;
    }

    private void showNodeWarning() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.node_warning_title)
                .setMessage(R.string.node_warning_message)
                .setPositiveButton(R.string.confirm, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        startNode();
                    }
                })
                .setNegativeButton(R.string.cancel, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        setSwitchSilently(false);
                    }
                })
                .setCancelable(false)
                .show();
    }

    private void startNode() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String err = Mobile.startNode();
                new Handler(Looper.getMainLooper()).post(new Runnable() {
                    @Override
                    public void run() {
                        if (err.isEmpty()) {
                            Toast.makeText(SettingsActivity.this,
                                    "TRN узел запущен (entry/mid/exit)", Toast.LENGTH_LONG).show();
                        } else {
                            Toast.makeText(SettingsActivity.this,
                                    "Ошибка запуска узла: " + err, Toast.LENGTH_LONG).show();
                            setSwitchSilently(false);
                        }
                    }
                });
            }
        }).start();
    }

    private void stopNode() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String err = Mobile.stopNode();
                new Handler(Looper.getMainLooper()).post(new Runnable() {
                    @Override
                    public void run() {
                        if (!err.isEmpty()) {
                            Toast.makeText(SettingsActivity.this, err, Toast.LENGTH_SHORT).show();
                            setSwitchSilently(true);
                        } else {
                            Toast.makeText(SettingsActivity.this,
                                    "TRN узел остановлен", Toast.LENGTH_SHORT).show();
                        }
                    }
                });
            }
        }).start();
    }
}
