package com.trn.app;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Настройки VPN-фильтра TRN в SharedPreferences: блокировка рекламы, обход
 * местных сайтов страны проживания и список приложений, которые полностью
 * минуют VPN-туннель (addDisallowedApplication).
 *
 * Настройки применяются при следующем подключении VPN; пока VPN работает,
 * пользователь получает подсказку переподключиться.
 */
public final class VpnPrefs {

    private static final String PREFS = "trn_vpn_prefs";
    private static final String KEY_ADBLOCK = "adblock";
    private static final String KEY_BYPASS_LOCAL = "bypass_local";
    private static final String KEY_LOCAL_COUNTRY = "local_country";
    private static final String KEY_EXCLUDED_APPS = "excluded_apps";

    /** Страна проживания по умолчанию (подсети для прямого маршрута мимо VPN). */
    public static final String DEFAULT_COUNTRY = "RU";

    private VpnPrefs() {
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static boolean isAdBlockEnabled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_ADBLOCK, true);
    }

    public static void setAdBlockEnabled(Context ctx, boolean on) {
        prefs(ctx).edit().putBoolean(KEY_ADBLOCK, on).apply();
    }

    public static boolean isBypassLocalEnabled(Context ctx) {
        return prefs(ctx).getBoolean(KEY_BYPASS_LOCAL, true);
    }

    public static void setBypassLocalEnabled(Context ctx, boolean on) {
        prefs(ctx).edit().putBoolean(KEY_BYPASS_LOCAL, on).apply();
    }

    public static String getLocalCountry(Context ctx) {
        return prefs(ctx).getString(KEY_LOCAL_COUNTRY, DEFAULT_COUNTRY);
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