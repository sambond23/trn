package com.trn.app;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import java.text.Collator;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Выбор приложений, которые «не видят» VPN: трафик таких приложений полностью
 * минует VPN-туннель (VpnService.Builder.addDisallowedApplication) — они
 * подключаются напрямую через физическую сеть, и местные сервисы не увидят
 * VPN-подключения. Список — все установленные приложения с иконкой в лончере
 * (TRN сам исключён: он уже минует VPN штатно).
 */
public class AppPickerActivity extends AppCompatActivity {

    /** package -> отображаемое имя (LinkedHashMap: порядок вставки = порядок сортировки). */
    private final Map<String, String> packages = new LinkedHashMap<>();
    private boolean[] checked = new boolean[0];
    private ListView listView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_app_picker);
        setTitle(R.string.app_picker_title);

        listView = findViewById(R.id.appListView);
        TextView emptyText = findViewById(R.id.emptyText);
        Button saveButton = findViewById(R.id.saveButton);
        Button cancelButton = findViewById(R.id.cancelButton);

        loadApps();
        if (packages.isEmpty()) {
            emptyText.setVisibility(View.VISIBLE);
            listView.setVisibility(View.GONE);
        } else {
            emptyText.setVisibility(View.GONE);
            listView.setVisibility(View.VISIBLE);

            final Set<String> selected = VpnPrefs.getExcludedApps(this);
            checked = new boolean[packages.size()];
            String[] labels = new String[packages.size()];
            int i = 0;
            for (Map.Entry<String, String> e : packages.entrySet()) {
                labels[i] = e.getValue();
                checked[i] = selected.contains(e.getKey());
                i++;
            }
            listView.setAdapter(new ArrayAdapter<>(this,
                    android.R.layout.simple_list_item_multiple_choice, labels));
            for (int k = 0; k < checked.length; k++) {
                listView.setItemChecked(k, checked[k]);
            }
            listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
                @Override
                public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                    checked[position] = !checked[position];
                    listView.setItemChecked(position, checked[position]);
                }
            });
        }

        saveButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                save();
            }
        });
        cancelButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
    }

    /** Собирает приложения с иконкой лончера (кроме TRN), отсортированные по имени. */
    private void loadApps() {
        PackageManager pm = getPackageManager();
        Intent launch = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> resolved = pm.queryIntentActivities(launch, 0);
        List<Map.Entry<String, String>> list = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (ResolveInfo ri : resolved) {
            String pkg = ri.activityInfo != null ? ri.activityInfo.packageName : null;
            if (pkg == null || pkg.equals(getPackageName()) || !seen.add(pkg)) {
                continue;
            }
            CharSequence label = ri.loadLabel(pm);
            list.add(new AbstractMap.SimpleEntry<>(pkg,
                    label != null ? label.toString() : pkg));
        }
        final Collator collator = Collator.getInstance(new Locale("ru"));
        Collections.sort(list, new Comparator<Map.Entry<String, String>>() {
            @Override
            public int compare(Map.Entry<String, String> a, Map.Entry<String, String> b) {
                return collator.compare(a.getValue(), b.getValue());
            }
        });
        for (Map.Entry<String, String> e : list) {
            packages.put(e.getKey(), e.getValue());
        }
    }

    /** Сохраняет выбранные пакеты в VpnPrefs и закрывает экран. */
    private void save() {
        Set<String> result = new HashSet<>();
        int i = 0;
        for (String pkg : packages.keySet()) {
            if (i < checked.length && checked[i]) {
                result.add(pkg);
            }
            i++;
        }
        VpnPrefs.setExcludedApps(this, result);
        if (TrnVpnService.isRunning()) {
            Toast.makeText(this, R.string.reconnect_hint, Toast.LENGTH_LONG).show();
        }
        finish();
    }
}