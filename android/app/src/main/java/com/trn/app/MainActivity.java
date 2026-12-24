package com.trn.app;

import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import mobile.Mobile;

/**
 * Главный экран TRN: кнопка подключения к сети и переход в настройки.
 */
public class MainActivity extends AppCompatActivity {

    private Button connectButton;
    private Button settingsButton;
    private TextView statusText;
    private boolean connected = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        connectButton = findViewById(R.id.connectButton);
        settingsButton = findViewById(R.id.settingsButton);
        statusText = findViewById(R.id.statusText);

        updateUI();

        connectButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (connected) {
                    disconnect();
                } else {
                    connect();
                }
            }
        });

        settingsButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, SettingsActivity.class));
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Синхронизируем статус с нативным слоем
        String status = Mobile.status();
        connected = status.equals("connected");
        updateUI();
    }

    private void connect() {
        setConnecting(true);
        // Подключаемся в фоновом потоке (Mobile.connect блокирует)
        new Thread(new Runnable() {
            @Override
            public void run() {
                String err = Mobile.connect("", "");
                new Handler(Looper.getMainLooper()).post(new Runnable() {
                    @Override
                    public void run() {
                        if (err.isEmpty()) {
                            connected = true;
                            updateUI();
                            Toast.makeText(MainActivity.this,
                                    "TRN подключён", Toast.LENGTH_SHORT).show();
                        } else {
                            Toast.makeText(MainActivity.this,
                                    "Ошибка подключения: " + err, Toast.LENGTH_LONG).show();
                            setConnecting(false);
                        }
                    }
                });
            }
        }).start();
    }

    private void disconnect() {
        Mobile.disconnect();
        connected = false;
        updateUI();
        Toast.makeText(MainActivity.this, "TRN отключён", Toast.LENGTH_SHORT).show();
    }

    private void setConnecting(boolean connecting) {
        connectButton.setEnabled(!connecting);
        if (connecting) {
            connectButton.setText(R.string.status_connecting);
            statusText.setText(R.string.status_connecting);
        } else {
            updateUI();
        }
    }

    private void updateUI() {
        if (connected) {
            connectButton.setText(R.string.disconnect_btn);
            statusText.setText(R.string.status_connected);
            statusText.setTextColor(getResources().getColor(android.R.color.holo_green_dark));
        } else {
            connectButton.setText(R.string.connect_btn);
            statusText.setText(R.string.status_disconnected);
            statusText.setTextColor(getResources().getColor(android.R.color.holo_red_dark));
        }
    }
}
