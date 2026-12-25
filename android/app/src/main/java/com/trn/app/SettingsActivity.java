package com.trn.app;

import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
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
 * Настройки TRN: блокировка рекламы, обход местных сайтов напрямую, выбор
 * приложений, которые минуют VPN, и переключатель "Стать узлом TRN"
 * с предупреждением.
 *
 * Настройки фильтра применяются при следующем подключении VPN; если VPN
 * уже работает — пользователь получает подсказку переподключиться.
 */
public class SettingsActivity extends AppCompatActivity {

    private Switch nodeSwitch;
    private Switch adBlockSwitch;
    private Switch bypassLocalSwitch;
    private TextView appsCountText;
    /** Подавляет реакцию слушателя при программной установке переключателя. */
    private boolean suppressSwitchCallback = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_settings);

        nodeSwitch = findViewById(R.id.nodeSwitch);
        adBlockSwitch = findViewById(R.id.adBlockSwitch);
        bypassLocalSwitch = findViewById(R.id.bypassLocalSwitch);
        appsCountText = findViewById(R.id.appsCountText);
        Button pickAppsButton = findViewById(R.id.pickAppsButton);
        Button backButton = findViewById(R.id.backButton);

        // Восстанавливаем реальное состояние из нативного слоя.
        nodeSwitch.setChecked(Mobile.nodeRunning());

        // Настройки фильтра — из SharedPreferences.
        adBlockSwitch.setChecked(VpnPrefs.isAdBlockEnabled(this));
        bypassLocalSwitch.setChecked(VpnPrefs.isBypassLocalEnabled(this));
        updateAppsCount();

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

        // Переключатели фильтра: сохраняем сразу; если VPN работает —
        // подсказываем, что применится оно при переподключении.
        CompoundButton.OnCheckedChangeListener filterListener =
                new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (suppressSwitchCallback) {
                    return;
                }
                if (buttonView.getId() == R.id.adBlockSwitch) {
                    VpnPrefs.setAdBlockEnabled(SettingsActivity.this, isChecked);
                } else {
                    VpnPrefs.setBypassLocalEnabled(SettingsActivity.this, isChecked);
                }
                if (TrnVpnService.isRunning()) {
                    Toast.makeText(SettingsActivity.this,
                            R.string.reconnect_hint, Toast.LENGTH_SHORT).show();
                }
            }
        };
        adBlockSwitch.setOnCheckedChangeListener(filterListener);
        bypassLocalSwitch.setOnCheckedChangeListener(filterListener);

        pickAppsButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(SettingsActivity.this, AppPickerActivity.class));
            }
        });

        backButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateAppsCount();
    }

    /** Счётчик выбранных приложений «мимо VPN». */
    private void updateAppsCount() {
        int n = VpnPrefs.getExcludedAppsCount(this);
        appsCountText.setText(n > 0
                ? getString(R.string.apps_count_fmt, n)
                : getString(R.string.apps_count_none));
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