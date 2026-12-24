//go:build windows

package mobile

// setNonblock на Windows не используется: VPN-насосы мобильного API
// работают только на Android/Linux (на ПК VPN-режим — internal/vpn/Wintun).
func setNonblock(fd int) error { return nil }
