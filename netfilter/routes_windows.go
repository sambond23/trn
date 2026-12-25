//go:build windows

package netfilter

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Маршруты к подсетям страны проживания добавляются в таблицу маршрутизации
// Windows напрямую через IP Helper API (iphlpapi.dll): они идут через
// физический шлюз и, как более специфичные, побеждают default route в TUN.
// Это тысячи префиксов, поэтому пакетные вызовы API, а не запуск route.exe
// на каждый префикс.

var (
	modIphlpapi              = windows.NewLazySystemDLL("iphlpapi.dll")
	procCreateIpForwardEntry = modIphlpapi.NewProc("CreateIpForwardEntry")
	procDeleteIpForwardEntry = modIphlpapi.NewProc("DeleteIpForwardEntry")
)

const (
	mibIPRouteTypeIndirect = 4 // MIB_IPROUTE_TYPE_INDIRECT (через шлюз)
	mibIPProtoNetMgmt      = 3 // MIB_IPPROTO_NETMGMT
)

// mibIpForwardRow — MIB_IPFORWARDROW (IPv4).
type mibIpForwardRow struct {
	Dest       uint32
	Mask       uint32
	Policy     uint32
	NextHop    uint32
	IfIndex    uint32
	Type       uint32
	Proto      uint32
	Age        uint32
	NextHopAS  uint32
	Metric1    uint32
	Metric2    uint32
	Metric3    uint32
	Metric4    uint32
	Metric5    uint32
}

// netOrderUint32 упаковывает IPv4-адрес в DWORD с сетевым порядком байт
// в памяти (как ожидают структуры MIB_*).
func netOrderUint32(a netip.Addr) uint32 {
	a4 := a.As4()
	return binary.LittleEndian.Uint32(a4[:])
}

func makeForwardRow(p netip.Prefix, ifIndex int, gw netip.Addr) mibIpForwardRow {
	return mibIpForwardRow{
		Dest:     netOrderUint32(p.Addr()),
		Mask:     netOrderUint32(prefixMask(p.Bits())),
		NextHop:  netOrderUint32(gw),
		IfIndex:  uint32(ifIndex),
		Type:     mibIPRouteTypeIndirect,
		Proto:    mibIPProtoNetMgmt,
		Metric1:  1,
		Metric2:  0,
		Metric3:  0,
		Metric4:  0,
		Metric5:  0,
	}
}

func prefixMask(bits int) netip.Addr {
	var b [4]byte
	for i := 0; i < 4; i++ {
		switch {
		case bits >= 8:
			b[i] = 0xff
			bits -= 8
		case bits > 0:
			b[i] = byte(0xff << (8 - bits))
			bits = 0
		}
	}
	return netip.AddrFrom4(b)
}

// AddPhysicalRoutes добавляет маршруты к prefixes через физический шлюз
// gateway (ifIndex — индекс физического интерфейса). Уже существующие
// маршруты не перезаписываются (existing) и не возвращаются в added — их
// не нужно удалять при очистке. failed — число ошибок добавления.
func AddPhysicalRoutes(ifIndex int, gateway string, prefixes []netip.Prefix) (added []netip.Prefix, existing, failed int) {
	gw, err := netip.ParseAddr(gateway)
	if err != nil || !gw.Is4() || ifIndex <= 0 {
		return nil, 0, len(prefixes)
	}
	gw = gw.Unmap()
	for _, p := range prefixes {
		p = p.Masked()
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p.Bits() > 32 {
			failed++
			continue
		}
		row := makeForwardRow(p, ifIndex, gw)
		r1, _, _ := procCreateIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
		switch {
		case r1 == 0:
			added = append(added, p)
		case r1 == uintptr(windows.ERROR_OBJECT_ALREADY_EXISTS):
			existing++
		default:
			failed++
		}
	}
	return added, existing, failed
}

// DeletePhysicalRoutes удаляет ранее добавленные маршруты (added из
// AddPhysicalRoutes). Возвращает число удалённых и число ошибок.
func DeletePhysicalRoutes(ifIndex int, gateway string, prefixes []netip.Prefix) (deleted, failed int) {
	gw, err := netip.ParseAddr(gateway)
	if err != nil || !gw.Is4() || ifIndex <= 0 {
		return 0, len(prefixes)
	}
	gw = gw.Unmap()
	for _, p := range prefixes {
		p = p.Masked()
		if !p.IsValid() || !p.Addr().Is4() {
			continue
		}
		row := makeForwardRow(p, ifIndex, gw)
		r1, _, _ := procDeleteIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
		if r1 == 0 || r1 == uintptr(windows.ERROR_NOT_FOUND) {
			deleted++
		} else {
			failed++
		}
	}
	return deleted, failed
}
