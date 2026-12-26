package com.trn.app;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Настройки VPN TRN в SharedPreferences: список приложений, которые полностью
 * минуют VPN-туннель (addDisallowedApplication) — их трафик не входит в туннель,
 * и местные сервисы не увидят VPN-подключения.
 *
 * Настройки применяются при следующем подключении VPN; пока VPN работает,
 * пользователь получает подсказку переподключиться.
 */
public final class VpnPrefs {

    private static final String PREFS = "trn_vpn_prefs";
    private static final String KEY_EXCLUDED_APPS = "excluded_apps";
    private static final String KEY_SEED = "seed_domain";

    private VpnPrefs() {
    }

    /** Seed-адрес сети TRN (домен или "host:port"); пусто = не задан. */
    public static String getSeed(Context ctx) {
        return prefs(ctx).getString(KEY_SEED, "").trim();
    }

    public static void setSeed(Context ctx, String seed) {
        prefs(ctx).edit().putString(KEY_SEED, seed.trim()).apply();
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Пакеты приложений, минующих VPN (копируемое множество). */
    public static Set<String> getExcludedApps(Context ctx) {
        return new HashSet<>(prefs(ctx).getStringSet(KEY_EXCLUDED_APPS,
                Collections.<String>emptySet()));
    }

    public static void setExcludedApps(Context ctx, Set<String> packages) {
        prefs(ctx).edit().putStringSet(KEY_EXCLUDED_APPS, packages).apply();
    }

    public static int getExcludedAppsCount(Context ctx) {
        return prefs(ctx).getStringSet(KEY_EXCLUDED_APPS, Collections.<String>emptySet()).size();
    }
}