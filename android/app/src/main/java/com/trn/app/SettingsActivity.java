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
import android.widget.EditText;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import mobile.Mobile;

/**
 * Настройки TRN: выбор приложений, которые минуют VPN,
 * и переключатель "Стать узлом TRN" с предупреждением.
 */
public class SettingsActivity extends AppCompatActivity {

    private Switch nodeSwitch;
    private TextView appsCountText;
    private TextView exitCountryText;
    /** Подавляет реакцию слушателя при программной установке переключателя. */
    private boolean suppressSwitchCallback = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_settings);

        nodeSwitch = findViewById(R.id.nodeSwitch);
        appsCountText = findViewById(R.id.appsCountText);
        exitCountryText = findViewById(R.id.exitCountryText);
        Button pickAppsButton = findViewById(R.id.pickAppsButton);
        Button pickExitCountryButton = findViewById(R.id.pickExitCountryButton);
        Button backButton = findViewById(R.id.backButton);

        // Восстанавливаем реальное состояние из нативного слоя.
        nodeSwitch.setChecked(Mobile.nodeRunning());

        updateAppsCount();
        updateExitCountry();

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

        pickAppsButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(SettingsActivity.this, AppPickerActivity.class));
            }
        });

        pickExitCountryButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showExitCountryPicker();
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
        updateExitCountry();
    }

    /** Счётчик выбранных приложений «мимо VPN». */
    private void updateAppsCount() {
        int n = VpnPrefs.getExcludedAppsCount(this);
        appsCountText.setText(n > 0
                ? getString(R.string.apps_count_fmt, n)
                : getString(R.string.apps_count_none));
    }

    /** Отображение выбранной страны exit-узла. */
    private void updateExitCountry() {
        String country = VpnPrefs.getExitCountry(this);
        String display = country.isEmpty() ? getString(R.string.exit_country_any) : country;
        exitCountryText.setText(getString(R.string.exit_country_current, display));
    }

    /** Диалог выбора страны exit-узла. */
    private void showExitCountryPicker() {
        final String[] countries = {"", "RU", "NL", "DE", "US", "FI", "SE", "CH"};
        final String[] countryNames = {
                getString(R.string.exit_country_any),
                "Россия (RU)",
                "Нидерланды (NL)",
                "Германия (DE)",
                "США (US)",
                "Финляндия (FI)",
                "Швеция (SE)",
                "Швейцария (CH)"
        };

        new AlertDialog.Builder(this)
                .setTitle(R.string.exit_country_title)
                .setItems(countryNames, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        VpnPrefs.setExitCountry(SettingsActivity.this, countries[which]);
                        updateExitCountry();
                        Toast.makeText(SettingsActivity.this,
                                getString(R.string.reconnect_hint), Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton(R.string.cancel, null)
                .show();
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