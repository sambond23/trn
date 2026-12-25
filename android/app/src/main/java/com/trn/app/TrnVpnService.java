package com.trn.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.IpPrefix;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.IOException;
import java.net.InetAddress;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import mobile.Mobile;

/**
 * VPN-сервис TRN: поднимает системный TUN-интерфейс Android (VpnService) и
 * отдаёт его Go-ядру (Mobile.startVpn).
 *
 * Весь IPv4-трафик приложений уходит в TUN, Go-ядро заворачивает IP-пакеты
 * в сеть TRN (IP-in-TRN) на exit-шлюз, ответы приходят обратно и пишутся в
 * TUN. IPv6-трафик уводится в TUN и дропается в Go — защита от утечек.
 *
 * DNS: приложениям выдаётся виртуальный DNS 10.200.0.53
 * (netfilter.VirtualDNS) — Go-ядро NAT-ит запросы к нему на 1.1.1.1 через
 * TRN и возвращает ответы от имени этого адреса; при включённой блокировке
 * рекламы запросы к рекламным доменам получают локальный NXDOMAIN.
 *
 * Местные сайты страны проживания: подсети исключаются из VPN-маршрутов
 * через Builder.excludeRoute (Android 13+) и идут напрямую с настоящим IP.
 * Кроме того, выбранные пользователем приложения полностью минуют VPN
 * (Builder.addDisallowedApplication) — их трафик не входит в туннель, и
 * местные сервисы не увидят VPN-подключения.
 *
 * Соединения самого приложения TRN (к seed/entry/mid/exit) исключены из VPN
 * через addDisallowedApplication(getPackageName()): они идут напрямую через
 * физическую сеть, иначе клиент TRN загонял бы сам себя в туннель.
 */
public class TrnVpnService extends VpnService {

    private static final String TAG = "TrnVpnService";
    private static final String CHANNEL_ID = "trn_vpn";
    private static final int NOTIF_ID = 1;

    public static final String ACTION_START = "com.trn.app.action.START";
    public static final String ACTION_STOP = "com.trn.app.action.STOP";
    public static final String ACTION_STATUS = "com.trn.app.action.STATUS";
    public static final String EXTRA_STATE = "state";
    public static final String EXTRA_ERROR = "error";

    public static final String STATE_CONNECTING = "connecting";
    public static final String STATE_CONNECTED = "connected";
    public static final String STATE_DISCONNECTED = "disconnected";

    /** MTU TUN: внешний пакет с заголовками TRN и шифрованием влазит в UDP 1500. */
    public static final int MTU = 1280;
    /** Виртуальный IP клиента в туннельной подсети exit-шлюза (tunnel.DefaultClientIP). */
    private static final String CLIENT_IP = "10.200.0.2";
    /** IPv6-адрес-заглушка: IPv6 уходит в TUN и дропается (нет утечки мимо VPN). */
    private static final String CLIENT_IPV6 = "fd00:1::2";
    /**
     * Виртуальный DNS-сервер (netfilter.VirtualDNS): приложения шлют DNS-запросы
     * сюда, Go-ядро NAT-ит их на 1.1.1.1 через TRN и возвращает ответы от имени
     * этого адреса. Заменён на 10.200.0.53 вместо 1.1.1.1, чтобы весь DNS шёл
     * через фильтр (блокировка рекламы) и не утекал мимо TRN.
     */
    private static final String DNS = "10.200.0.53";

    private static volatile boolean running = false;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    /** Поколение запуска: отменяет устаревшие фоновые подключения. */
    private final AtomicInteger startSeq = new AtomicInteger(0);
    private volatile boolean stopRequested = false;

    /** true, пока VPN-интерфейс поднят и трафик идёт через TRN. */
    public static boolean isRunning() {
        return running;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_STOP.equals(action)) {
            shutdown();
            return START_NOT_STICKY;
        }
        if (ACTION_START.equals(action)) {
            if (running) {
                goForeground(getString(R.string.status_connected));
                broadcastStatus(STATE_CONNECTED, null);
                return START_STICKY;
            }
            stopRequested = false;
            // Сервис сразу становится foreground: иначе Android 8+ остановит
            // его, как только пользователь свернёт приложение (VPN пропадёт).
            goForeground(getString(R.string.status_connecting));
            final int seq = startSeq.incrementAndGet();
            broadcastStatus(STATE_CONNECTING, null);
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    connectAndEstablish(seq);
                }
            }, "trn-vpn-connect");
            t.start();
            return START_STICKY;
        }
        // Перезапуск системой с null-intent или неизвестное действие:
        // восстановить состояние VPN нельзя — корректно завершаемся.
        shutdown();
        return START_NOT_STICKY;
    }

    /**
     * Фоновый поток: настройки фильтра в Go-ядре, подключение к сети TRN,
     * затем поднятие TUN (тоже здесь: builder/excludeRoute/establish —
     * binder-вызовы, работают из любого потока; на главном потоке они
     * замораживали интерфейс при большом списке маршрутов).
     */
    private void connectAndEstablish(final int seq) {
        configureGoKernel();
        String err;
        try {
            if ("connected".equals(Mobile.status())) {
                err = "";
            } else {
                err = Mobile.connect("", "");
            }
        } catch (Throwable t) {
            err = "connect: " + t;
        }
        if (seq != startSeq.get()) {
            // Пока подключались, пользователь отменил или начал новое подключение:
            // Go-ядро само отбросило устаревший результат (поколение Connect).
            return;
        }
        if (err == null || !err.isEmpty()) {
            fail(seq, "Ошибка подключения: " + (err == null ? "неизвестно" : err));
            return;
        }
        if (seq != startSeq.get()) {
            return;
        }
        establishTun(seq);
    }

    /**
     * Задаёт Go-ядру настройки VPN-фильтра (фоновый поток, до Connect):
     * блокировка рекламы, обход местных сайтов, каталог кэша списков.
     * Списки загружаются сразу (кэш или встроенный запасной), обновление — в фоне.
     */
    private void configureGoKernel() {
        long t0 = System.currentTimeMillis();
        try {
            Mobile.configureVpn(
                    VpnPrefs.isAdBlockEnabled(this),
                    VpnPrefs.isBypassLocalEnabled(this),
                    VpnPrefs.getLocalCountry(this),
                    getFilesDir().getAbsolutePath());
            Log.i(TAG, "Go-ядро настроено за " + (System.currentTimeMillis() - t0) + " мс");
        } catch (Throwable t) {
            Log.w(TAG, "configureVpn: " + t);
        }
    }

    /** Фоновый поток: создаёт TUN (VpnService.Builder) и передаёт fd в Go-ядро. */
    private void establishTun(final int seq) {
        ParcelFileDescriptor pfd = null;
        try {
            long t0 = System.currentTimeMillis();
            pfd = establishBuilder(true);
            Log.i(TAG, "TUN поднят за " + (System.currentTimeMillis() - t0) + " мс");
        } catch (Throwable t) {
            // Слишком много маршрутов для binder-транзакции и т.п.: повторяем
            // без исключений местных подсетей (VPN работает, местные сайты
            // идут через туннель).
            Log.w(TAG, "TUN с исключениями не поднялся, пробую без них: " + t);
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (IOException ignored) {
                }
            }
            try {
                pfd = establishBuilder(false);
            } catch (Throwable t2) {
                fail(seq, "VPN: " + t2);
                return;
            }
        }
        if (pfd == null) {
            fail(seq, "Не удалось создать VPN-интерфейс: нет разрешения VpnService");
            return;
        }
        try {
            // Дескриптор переходит во владение Go: Go читает/пишет TUN и
            // закрывает его в Mobile.stopVpn() (VPN-интерфейс исчезает).
            int fd = pfd.detachFd();
            pfd = null;
            String verr = Mobile.startVpn(fd, MTU);
            if (verr != null && !verr.isEmpty()) {
                fail(seq, "Ошибка запуска VPN: " + verr);
                return;
            }
            running = true;
            Log.i(TAG, "VPN запущен: TUN fd=" + fd + " MTU=" + MTU
                    + " IP=" + CLIENT_IP + " DNS=" + DNS);
            updateNotification(getString(R.string.status_connected));
            broadcastStatus(STATE_CONNECTED, null);
        } catch (Throwable t) {
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (IOException ignored) {
                }
            }
            fail(seq, "VPN: " + t);
        }
    }

    /**
     * Создаёт TUN через VpnService.Builder. При withLocalExclusions=true
     * добавляет исключение местных подсетей из VPN-маршрутов
     * (Builder.excludeRoute, Android 13+).
     */
    private ParcelFileDescriptor establishBuilder(boolean withLocalExclusions) {
        Builder b = new Builder();
        b.setSession("TRN");
        b.setMtu(MTU);
        b.addAddress(CLIENT_IP, 32);
        b.addAddress(CLIENT_IPV6, 64);
        b.addRoute("0.0.0.0", 0);
        b.addRoute("::", 0); // IPv6 в TUN и дроп (защита от утечек мимо VPN)
        b.addDnsServer(DNS);
        try {
            // Трафик самого TRN-клиента (этот же процесс) — мимо туннеля.
            b.addDisallowedApplication(getPackageName());
        } catch (PackageManager.NameNotFoundException e) {
            Log.w(TAG, "addDisallowedApplication: " + e);
        }
        // Выбранные пользователем приложения полностью минуют VPN:
        // их трафик не входит в туннель (местные сервисы не видят VPN).
        for (String pkg : VpnPrefs.getExcludedApps(this)) {
            try {
                b.addDisallowedApplication(pkg);
            } catch (PackageManager.NameNotFoundException e) {
                Log.w(TAG, "addDisallowedApplication(" + pkg + "): " + e);
            }
        }
        if (withLocalExclusions) {
            addLocalExclusions(b);
        }
        return b.establish();
    }

    /**
     * Исключает подсети страны проживания из VPN-маршрутов через
     * Builder.excludeRoute (Android 13+): трафик к этим подсетям идёт
     * напрямую через физическую сеть с настоящим IP, мимо туннеля.
     */
    private void addLocalExclusions(Builder b) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            Log.i(TAG, "excludeRoute недоступен (Android ниже 13): местные сайты пойдут через VPN");
            return;
        }
        if (!VpnPrefs.isBypassLocalEnabled(this)) {
            Log.i(TAG, "Обход местных сайтов выключен в настройках");
            return;
        }
        long t0 = System.currentTimeMillis();
        String data;
        try {
            data = Mobile.localCIDRs();
        } catch (Throwable t) {
            Log.w(TAG, "localCIDRs: " + t);
            return;
        }
        if (data == null || data.isEmpty()) {
            Log.w(TAG, "Список местных подсетей пуст: обход недоступен");
            return;
        }
        // gomobile не поддерживает []string: LocalCIDRs отдаёт подсети
        // одной строкой, разделённой переводами строк.
        String[] cidrs = data.split("\n");
        int added = 0;
        int failed = 0;
        for (String cidr : cidrs) {
            try {
                // IpPrefix.valueOf в SDK нет — парсим "a.b.c.d/nn" вручную.
                int slash = cidr.indexOf('/');
                if (slash <= 0) {
                    failed++;
                    continue;
                }
                InetAddress addr = InetAddress.getByName(cidr.substring(0, slash));
                int len = Integer.parseInt(cidr.substring(slash + 1));
                b.excludeRoute(new IpPrefix(addr, len));
                added++;
            } catch (Throwable t) {
                failed++;
            }
        }
        Log.i(TAG, "excludeRoute: добавлено " + added + " из " + cidrs.length
                + " подсетей" + (failed > 0 ? ", ошибок: " + failed : "")
                + " за " + (System.currentTimeMillis() - t0) + " мс");
    }

    /** Ошибка подключения/запуска VPN: уведомляем UI и останавливаем сервис. */
    private void fail(final int seq, final String message) {
        Log.e(TAG, message);
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                if (seq != startSeq.get()) {
                    return;
                }
                startSeq.incrementAndGet(); // отменяем всё, что ещё в полёте
                stopRequested = true;
                running = false;
                safeStopVpnAndDisconnect();
                stopForeground(STOP_FOREGROUND_REMOVE);
                broadcastStatus(STATE_DISCONNECTED, message);
                stopSelf();
            }
        });
    }

    /** Полная остановка VPN и сессии TRN. Идемпотентна. */
    private void shutdown() {
        startSeq.incrementAndGet(); // отменяем незавершённое подключение
        stopRequested = true;
        boolean wasRunning = running;
        running = false;
        safeStopVpnAndDisconnect();
        if (wasRunning) {
            Log.i(TAG, "VPN остановлен");
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
        broadcastStatus(STATE_DISCONNECTED, null);
        stopSelf();
    }

    /** Уведомление foreground-сервиса (постоянное, с кнопкой «Отключить»). */
    private Notification buildNotification(String text) {
        Intent stop = new Intent(this, TrnVpnService.class);
        stop.setAction(ACTION_STOP);
        PendingIntent pi = PendingIntent.getService(this, 0, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder nb = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        nb.setContentTitle("TRN VPN")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setOngoing(true)
                .addAction(android.R.drawable.ic_lock_lock, getString(R.string.disconnect_btn), pi);
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            nb.setPriority(Notification.PRIORITY_LOW);
        }
        return nb.build();
    }

    /** Переводит сервис в foreground (канал уведомлений создаётся один раз). */
    private void goForeground(String text) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
                NotificationChannel ch = new NotificationChannel(CHANNEL_ID,
                        "TRN VPN", NotificationManager.IMPORTANCE_LOW);
                ch.setDescription("Состояние VPN-подключения TRN");
                nm.createNotificationChannel(ch);
            }
        }
        try {
            startForeground(NOTIF_ID, buildNotification(text));
        } catch (Throwable t) {
            Log.w(TAG, "startForeground: " + t);
        }
    }

    private void updateNotification(String text) {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.notify(NOTIF_ID, buildNotification(text));
            }
        } catch (Throwable t) {
            Log.w(TAG, "updateNotification: " + t);
        }
    }

    private void safeStopVpnAndDisconnect() {
        try {
            Mobile.stopVpn();
        } catch (Throwable t) {
            Log.w(TAG, "stopVpn: " + t);
        }
        try {
            Mobile.disconnect();
        } catch (Throwable t) {
            Log.w(TAG, "disconnect: " + t);
        }
    }

    private void broadcastStatus(String state, String error) {
        Intent status = new Intent(ACTION_STATUS);
        status.setPackage(getPackageName());
        status.putExtra(EXTRA_STATE, state);
        if (error != null && !error.isEmpty()) {
            status.putExtra(EXTRA_ERROR, error);
        }
        sendBroadcast(status);
    }

    /**
     * Система отзывает VPN: пользователь отключил его в настройках или
     * другое VPN-приложение перехватило управление.
     */
    @Override
    public void onRevoke() {
        Log.i(TAG, "VPN отозван системой");
        shutdown();
    }

    @Override
    public void onDestroy() {
        startSeq.incrementAndGet();
        stopRequested = true;
        running = false;
        safeStopVpnAndDisconnect();
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }
}