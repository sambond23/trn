//go:build !windows || !amd64

// Package vpn — десктопный VPN-режим TRN. Реализация Wintun TUN есть только
// для Windows x64 (vpn_windows.go); на остальных платформах — заглушка.
package vpn

import (
	"context"
	"errors"

	"trn/internal"
)

// Options — настройки VPN-режима.
type Options struct {
	DNS          string
	AdBlock      bool
	BypassLocal  bool
	LocalCountry string
	CacheDir     string
}

// Start на неподдерживаемых платформах возвращает ошибку.
func Start(ctx context.Context, cli *internal.TRNClient, opts Options) error {
	return errors.New("VPN-режим (Wintun TUN) пока реализован только для Windows x64")
}

// EnsureElevated на платформах без Wintun ничего не проверяет
// (Start всё равно вернёт ошибку несовместимости).
func EnsureElevated() error { return nil }

// RelaunchElevated на платформах без Wintun не поддерживается.
func RelaunchElevated(args []string) error {
	return errors.New("самоэлевация доступна только на Windows x64")
}
