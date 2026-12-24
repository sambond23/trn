package com.trn.app;

import android.app.AlertDialog;
import android.content.DialogInterface;
import android.os.Bundle;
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

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_settings);

        nodeSwitch = findViewById(R.id.nodeSwitch);
        nodeSummary = findViewById(R.id.nodeSummary);
        Button backButton = findViewById(R.id.backButton);

        // Восстанавливаем состояние из нативного слоя
        boolean nodeRunning = isNodeRunning();
        nodeSwitch.setChecked(nodeRunning);

        nodeSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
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

    private boolean isNodeRunning() {
        // Проверяем через нативный слой (всегда false на старте, т.к. нет экспортированной ф-ции)
        // Ориентируемся на локальное состояние переключателя
        return nodeSwitch.isChecked();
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
                        nodeSwitch.setChecked(false);
                    }
                })
                .setCancelable(false)
                .show();
    }

    private void startNode() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                String err = Mobile.startNode();
                new android.os.Handler(android.os.Looper.getMainLooper()).post(new Runnable() {
                    @Override
                    public void run() {
                        if (err.isEmpty()) {
                            Toast.makeText(SettingsActivity.this,
                                    "TRN узел запущен (entry/mid/exit)", Toast.LENGTH_LONG).show();
                        } else {
                            Toast.makeText(SettingsActivity.this,
                                    "Ошибка запуска узла: " + err, Toast.LENGTH_LONG).show();
                            nodeSwitch.setChecked(false);
                        }
                    }
                });
            }
        }).start();
    }

    private void stopNode() {
        String err = Mobile.stopNode();
        if (!err.isEmpty()) {
            Toast.makeText(SettingsActivity.this, err, Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(SettingsActivity.this, "TRN узел остановлен", Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    protected void onDestroy() {
        // Не останавливаем узел при выходе из настроек — он продолжает работать
        super.onDestroy();
    }
}
