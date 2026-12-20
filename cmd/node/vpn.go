package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"trn/internal"
	"trn/internal/vpn"
)

// runVPN — VPN-режим: весь трафик системы идёт через TRN (IP-in-TRN + Wintun).
// Никаких SOCKS5 и ручных настроек прокси: запустил (от администратора) — и
// браузер/приложения уже в сети TRN. duration > 0 — сессия завершится сама
// (для автотестов); иначе — до Ctrl+C.
func runVPN(cfg *internal.Config, duration time.Duration) {
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		log.Fatalf("[VPN] connect: %v", err)
	}
	if _, err := cli.SelectExit(""); err != nil {
		log.Fatalf("[VPN] exit select: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, duration)
		defer cancel()
		log.Printf("[VPN] сессия завершится автоматически через %s", duration)
	}
	if err := vpn.Start(ctx, cli, vpn.Options{}); err != nil {
		log.Fatalf("[VPN] %v", err)
	}
	log.Printf("[VPN] отключено, маршруты восстановлены")
}
