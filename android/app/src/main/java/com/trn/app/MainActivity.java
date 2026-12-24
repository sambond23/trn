package com.trn.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import mobile.Mobile;

/**
 * Главный экран TRN: подключение к сети через системный VPN (VpnService)
 * и переход в настройки.
 */
public class MainActivity extends AppCompatActivity {

    private static final int REQ_VPN_CONSENT = 1001;

    private Button connectButton;
    private Button settingsButton;
    private TextView statusText;

    /** disconnected | connecting | connected */
    private String uiState = TrnVpnService.STATE_DISCONNECTED;
    private boolean receiverRegistered = false;

    /** Статусы от VPN-сервиса (подключение/ошибка/отключение). */
    private final BroadcastReceiver statusReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String state = intent.getStringExtra(TrnVpnService.EXTRA_STATE);
            String error = intent.getStringExtra(TrnVpnService.EXTRA_ERROR);
            if (error != null && !error.isEmpty()) {
                Toast.makeText(MainActivity.this, error, Toast.LENGTH_LONG).show();
            }
            if (state != null) {
                uiState = state;
                updateUI();
            }
        }
    };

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
                if (TrnVpnService.STATE_DISCONNECTED.equals(uiState)) {
                    requestConnect();
                } else {
                    disconnect();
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
        IntentFilter filter = new IntentFilter(TrnVpnService.ACTION_STATUS);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(statusReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(statusReceiver, filter);
        }
        receiverRegistered = true;
        syncState();
    }

    @Override
    protected void onPause() {
        if (receiverRegistered) {
            unregisterReceiver(statusReceiver);
            receiverRegistered = false;
        }
        super.onPause();
    }

    /** Синхронизация UI с реальным состоянием сервиса/ядра. */
    private void syncState() {
        String status = Mobile.status();
        if (TrnVpnService.isRunning() && "connected".equals(status)) {
            uiState = TrnVpnService.STATE_CONNECTED;
        } else if ("connecting".equals(status)) {
            uiState = TrnVpnService.STATE_CONNECTING;
        } else {
            uiState = TrnVpnService.STATE_DISCONNECTED;
        }
        updateUI();
    }

    /** Запрос разрешения Android на VPN (VpnService.prepare), затем запуск. */
    private void requestConnect() {
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            startActivityForResult(consent, REQ_VPN_CONSENT);
            return;
        }
        startVpnService();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_CONSENT) {
            if (resultCode == RESULT_OK) {
                startVpnService();
            } else {
                Toast.makeText(this, R.string.vpn_permission_denied, Toast.LENGTH_LONG).show();
            }
        }
    }

    private void startVpnService() {
        uiState = TrnVpnService.STATE_CONNECTING;
        updateUI();
        Intent i = new Intent(this, TrnVpnService.class);
        i.setAction(TrnVpnService.ACTION_START);
        startService(i);
    }

    private void disconnect() {
        Intent i = new Intent(this, TrnVpnService.class);
        i.setAction(TrnVpnService.ACTION_STOP);
        startService(i);
    }

    private void updateUI() {
        if (TrnVpnService.STATE_CONNECTED.equals(uiState)) {
            connectButton.setText(R.string.disconnect_btn);
            connectButton.setEnabled(true);
            statusText.setText(R.string.status_connected);
            statusText.setTextColor(getResources().getColor(android.R.color.holo_green_dark));
        } else if (TrnVpnService.STATE_CONNECTING.equals(uiState)) {
            connectButton.setText(R.string.cancel_btn);
            connectButton.setEnabled(true);
            statusText.setText(R.string.status_connecting);
            statusText.setTextColor(getResources().getColor(android.R.color.darker_gray));
        } else {
            connectButton.setText(R.string.connect_btn);
            connectButton.setEnabled(true);
            statusText.setText(R.string.status_disconnected);
            statusText.setTextColor(getResources().getColor(android.R.color.holo_red_dark));
        }
    }
}
