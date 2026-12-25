//go:build !windows

package netfilter

import "net/netip"

// AddPhysicalRoutes на не-Windows платформах не используется (маршруты
// страны на Android исключаются через VpnService.Builder.excludeRoute).
func AddPhysicalRoutes(ifIndex int, gateway string, prefixes []netip.Prefix) (added []netip.Prefix, existing, failed int) {
	return nil, 0, 0
}

// DeletePhysicalRoutes на не-Windows платформах ничего не делает.
func DeletePhysicalRoutes(ifIndex int, gateway string, prefixes []netip.Prefix) (deleted, failed int) {
	return 0, 0
}
