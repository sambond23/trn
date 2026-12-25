package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"trn/internal"
	"trn/internal/tunnel"
	"trn/internal/vpn"
	"trn/netfilter"
)

// runVPN — VPN-режим: весь трафик системы идёт через TRN (IP-in-TRN + Wintun).
// Никаких SOCKS5 и ручных настроек прокси: запустил (от администратора) — и
// браузер/приложения уже в сети TRN. duration > 0 — сессия завершится сама
// (для автотестов); иначе — до Ctrl+C.
func runVPN(cfg *internal.Config, duration time.Duration, adBlock, bypassLocal bool, localCountry string) {
	if err := vpn.EnsureElevated(); err != nil {
		// Без прав администратора — просим UAC и перезапускаемся сами:
		// пользователь просто запускает trn.exe --vpn из любой консоли.
		if rerr := vpn.RelaunchElevated(os.Args[1:]); rerr != nil {
			fatalErr("[VPN] %v; автозапуск с правами не удался: %v", err, rerr)
		}
		log.Printf("[VPN] права получены: VPN-сессия работает в новом окне; закрыть окно (или Ctrl+C) = отключиться")
		return
	}
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		fatalErr("[VPN] connect: %v\n\nПодсказка: проверьте, что внешний seed 2.26.197.80:50051 доступен.\nЕсли вы в корпоративной сети/VPN — попробуйте отключить другие VPN (VanyaVPN, Outline).", err)
	}
	if _, err := cli.SelectExit(""); err != nil {
		fatalErr("[VPN] exit select: %v\n\nВ реестре нет exit-узлов. Проверьте, что на сервере запущены все 3 роли (entry/mid/exit).", err)
	}
	// Проба туннеля ДО подъёма адаптера: один ICMP-пакет проходит
	// client → TRN (entry→mid→exit) → TUN → NAT → 1.1.1.1 → обратно.
	// Заодно exit-шлюз лениво поднимается раньше, чем пойдёт реальный
	// трафик из TUN. Пакеты проб чистит pumpIn уже после старта VPN.
	probeTunnel(cli)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, duration)
		defer cancel()
		log.Printf("[VPN] сессия завершится автоматически через %s", duration)
	}
	cacheDir := ""
	if d, err := os.UserCacheDir(); err == nil {
		cacheDir = filepath.Join(d, "trn")
	}
	opts := vpn.Options{
		AdBlock:      adBlock,
		BypassLocal:  bypassLocal,
		LocalCountry: netfilter.NormalizeCountry(localCountry),
		CacheDir:     cacheDir,
	}
	log.Printf("[VPN] настройки: блокировка рекламы=%v, местные сайты напрямую=%v (страна %s), кэш=%s",
		opts.AdBlock, opts.BypassLocal, opts.LocalCountry, cacheDir)
	if err := vpn.Start(ctx, cli, opts); err != nil {
		fatalErr("[VPN] %v", err)
	}
	log.Printf("[VPN] отключено, маршруты восстановлены")
}

// probeTunnel шлёт ICMP echo от виртуального IP клиента через TRN и ждёт
// ответа; сообщает, работает ли IP-туннель, до начала захвата маршрутов.
func probeTunnel(cli *internal.TRNClient) {
	clientIP := net.ParseIP(tunnel.DefaultClientIP).To4()
	targetIP := net.ParseIP("1.1.1.1").To4()
	inner := tunnel.BuildICMPEcho(clientIP, targetIP, 0x7a01, 1, []byte("trn-vpn-probe"))
	if err := cli.SendTunnelPacket(inner); err != nil {
		log.Printf("[VPN] probe: send failed: %v", err)
		return
	}
	deadline := time.After(6 * time.Second)
	for {
		select {
		case pkt := <-cli.TunnelPackets():
			if ok, _, _ := tunnel.IsICMPEchoReply(pkt, targetIP, clientIP); ok {
				log.Printf("[VPN] probe: ICMP-пакет прошёл TRN туда и обратно — туннель работает")
				return
			}
		case <-deadline:
			log.Printf("[VPN] probe: НЕТ ответа за 6 секунд — проверьте exit-узлы (tunnel_exit)")
			return
		}
	}
}
