package com.trn.app;

import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.ImageView;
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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Выбор приложений, которые «не видят» VPN: трафик таких приложений полностью
 * минует VPN-туннель (VpnService.Builder.addDisallowedApplication) — они
 * подключаются напрямую через физическую сеть, и местные сервисы не увидят
 * VPN-подключения. Список — все установленные приложения с иконками (TRN сам
 * исключён: он уже минует VPN штатно).
 *
 * ВАЖНО: весь сбор списка (queryIntentActivities + loadLabel + сортировка) и
 * загрузка иконок выполняются в ФОНОВЫХ потоках. На MIUI каждый binder-вызов
 * PackageManager (loadLabel/loadIcon) занимает ~10 мс; синхронный сбор ~470
 * приложений вешал main thread на ~5 с — MIUI убивал экран как ANR.
 */
public class AppPickerActivity extends AppCompatActivity {

    /** package -> отображаемое имя (LinkedHashMap: порядок сортировки). */
    private final Map<String, String> packages = new LinkedHashMap<>();
    /** Кэш загруженных иконок (package -> drawable). */
    private final ConcurrentHashMap<String, Drawable> iconCache = new ConcurrentHashMap<>();
    /** Пакеты, иконки которых уже запрошены (чтобы не дублировать задачи). */
    private final Set<String> iconPending = ConcurrentHashMap.newKeySet();
    private ExecutorService worker;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private PackageManager pm;

    private String[] pkgs = new String[0];   // пакеты в порядке отображения
    private String[] labels = new String[0]; // имена в том же порядке
    private boolean[] checked = new boolean[0];
    private ListView listView;
    private TextView emptyText;
    private boolean loading = true;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_app_picker);
        setTitle(R.string.app_picker_title);

        pm = getPackageManager();
        worker = Executors.newFixedThreadPool(2);

        listView = findViewById(R.id.appListView);
        emptyText = findViewById(R.id.emptyText);
        Button saveButton = findViewById(R.id.saveButton);
        Button cancelButton = findViewById(R.id.cancelButton);

        // Пустой список с надписью «Загрузка…» — данные придут из фонового потока.
        emptyText.setVisibility(View.VISIBLE);
        emptyText.setText(R.string.app_picker_loading);
        listView.setVisibility(View.GONE);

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

        // Сбор списка — в фоне (binder-вызовы PackageManager).
        worker.execute(new Runnable() {
            @Override
            public void run() {
                loadApps();
                final Set<String> selected = VpnPrefs.getExcludedApps(AppPickerActivity.this);
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        onAppsLoaded(selected);
                    }
                });
            }
        });
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (worker != null) {
            worker.shutdownNow();
        }
    }

    /** Заполняет экран списком (вызывается в main thread после фоновой загрузки). */
    private void onAppsLoaded(Set<String> selected) {
        loading = false;
        if (packages.isEmpty()) {
            emptyText.setText(R.string.app_picker_empty);
            emptyText.setVisibility(View.VISIBLE);
            listView.setVisibility(View.GONE);
            return;
        }
        emptyText.setVisibility(View.GONE);
        listView.setVisibility(View.VISIBLE);

        pkgs = packages.keySet().toArray(new String[0]);
        labels = packages.values().toArray(new String[0]);
        checked = new boolean[pkgs.length];
        for (int i = 0; i < pkgs.length; i++) {
            checked[i] = selected.contains(pkgs[i]);
        }
        listView.setAdapter(new AppAdapter());
        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                checked[position] = !checked[position];
                ((CheckBox) view.findViewById(R.id.appCheck)).setChecked(checked[position]);
            }
        });
    }

    /** Адаптер списка: иконка + имя приложения + чекбокс выбора. */
    private final class AppAdapter extends BaseAdapter {

        @Override
        public int getCount() {
            return labels.length;
        }

        @Override
        public String getItem(int position) {
            return labels[position];
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            View row = convertView;
            ViewHolder holder;
            if (row == null) {
                row = LayoutInflater.from(parent.getContext())
                        .inflate(R.layout.item_app_picker, parent, false);
                holder = new ViewHolder(
                        (ImageView) row.findViewById(R.id.appIcon),
                        (TextView) row.findViewById(R.id.appName),
                        (CheckBox) row.findViewById(R.id.appCheck));
                row.setTag(holder);
            } else {
                holder = (ViewHolder) row.getTag();
            }
            final String pkg = pkgs[position];
            Drawable d = iconCache.get(pkg);
            holder.icon.setTag(pkg);
            if (d != null) {
                holder.icon.setImageDrawable(d);
            } else {
                // Заглушка + асинхронная загрузка.
                holder.icon.setImageResource(android.R.drawable.sym_def_app_icon);
                scheduleIconLoad(pkg, holder.icon);
            }
            holder.name.setText(labels[position]);
            holder.check.setChecked(checked[position]);
            return row;
        }
    }

    private static final class ViewHolder {
        final ImageView icon;
        final TextView name;
        final CheckBox check;

        ViewHolder(ImageView icon, TextView name, CheckBox check) {
            this.icon = icon;
            this.name = name;
            this.check = check;
        }
    }

    /** Загружает иконку пакета в фоне и ставит её, если строка ещё видна. */
    private void scheduleIconLoad(final String pkg, final ImageView iconView) {
        if (!iconPending.add(pkg)) {
            return; // уже загружается или загружена
        }
        worker.execute(new Runnable() {
            @Override
            public void run() {
                Drawable d = null;
                try {
                    d = pm.getApplicationIcon(pkg);
                } catch (Throwable ignored) {
                    // Иконка недоступна — остаётся заглушка.
                }
                if (d == null) {
                    return;
                }
                final Drawable icon = d;
                iconCache.put(pkg, icon);
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (pkg.equals(iconView.getTag())) {
                            iconView.setImageDrawable(icon);
                        }
                    }
                });
            }
        });
    }

    /** Собирает установленные приложения (кроме TRN), сортировка по имени. */
    private void loadApps() {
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
        if (loading) {
            return; // список ещё не загружен — сохранять нечего
        }
        Set<String> result = new HashSet<>();
        for (int i = 0; i < pkgs.length; i++) {
            if (checked[i]) {
                result.add(pkgs[i]);
            }
        }
        VpnPrefs.setExcludedApps(this, result);
        if (TrnVpnService.isRunning()) {
            Toast.makeText(this, R.string.reconnect_hint, Toast.LENGTH_LONG).show();
        }
        finish();
    }
}