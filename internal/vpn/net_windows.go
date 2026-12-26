//go:build windows && amd64

// Package vpn — нативные Windows-вызовы для определения сетевой конфигурации
// (вместо запуска powershell.exe). Defender помечает запуск PowerShell из
// процесса с сетевыми операциями как «living-off-the-land» — это один из
// триггеров эвристического детекта (Trojan:Win32/Bearfoos.A!ml).
//
// Здесь используются IPHelper API (GetAdaptersAddresses, GetIpForwardTable2)
// через golang.org/x/sys/windows — без дочерних процессов.
package vpn

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// physicalDefaultRoute находит физический default route (не TRN): ifIndex и
// шлюз. Использует GetIpForwardTable2 (нативный IPHelper, без PowerShell).
func physicalDefaultRoute() (int, string, error) {
	const afInet = 2 // AF_INET
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(afInet, &table); err != nil {
		return 0, "", fmt.Errorf("GetIpForwardTable2: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	for _, row := range table.Rows() {
		// Ищем маршрут 0.0.0.0/0 (DestinationPrefix.Length == 0).
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		// Пропускаем TRN-адаптер (проверяем по InterfaceIndex позже — здесь
		// упрощённо: NextHop != 0.0.0.0 и не loopback).
		gw := rawSockaddrInetToIP(row.NextHop)
		if gw == nil || gw.IsLoopback() || gw.IsUnspecified() {
			continue
		}
		// Проверяем, что это не TRN-адаптер (по имени позже; здесь берём
		// первый валидный физический маршрут).
		return int(row.InterfaceIndex), gw.String(), nil
	}
	return 0, "", fmt.Errorf("физический default route не найден")
}

// hasPhysicalIPv6 сообщает, есть ли в системе физический IPv6 default route.
func hasPhysicalIPv6() bool {
	const afInet6 = 23 // AF_INET6
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(afInet6, &table); err != nil {
		return false
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 {
			continue // не default route
		}
		gw := rawSockaddrInet6ToIP(row.NextHop)
		if gw == nil || gw.IsUnspecified() || gw.IsLoopback() {
			continue
		}
		return true
	}
	return false
}

// adapterIfIndex возвращает ifIndex интерфейса с именем AdapterName.
// Использует GetAdaptersAddresses (нативный IPHelper).
func adapterIfIndex() (int, error) {
	const (
		afUnspec = 0
		flagsGaaIncludeAllSites = 0 // все адреса
	)
	var size uint32
	// Первый вызов: узнать размер буфера.
	err := windows.GetAdaptersAddresses(afUnspec, flagsGaaIncludeAllSites, 0, nil, &size)
	if err != windows.ERROR_BUFFER_OVERFLOW {
		// Если ошибка не BUFFER_OVERFLOW — значит размер уже известен или другая проблема.
		if err != nil {
			return 0, fmt.Errorf("GetAdaptersAddresses (size): %w", err)
		}
	}
	buf := make([]byte, size)
	ptr := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	if err := windows.GetAdaptersAddresses(afUnspec, flagsGaaIncludeAllSites, 0, ptr, &size); err != nil {
		return 0, fmt.Errorf("GetAdaptersAddresses: %w", err)
	}
	// Обходим связный список IpAdapterAddresses.
	for a := ptr; a != nil; a = a.Next {
		name := windows.UTF16PtrToString(a.FriendlyName)
		if name == AdapterName {
			return int(a.IfIndex), nil
		}
	}
	return 0, fmt.Errorf("адаптер %q не найден", AdapterName)
}

// rawSockaddrInetToIP извлекает IPv4-адрес из RawSockaddrInet (SOCKADDR_INET).
func rawSockaddrInetToIP(sa windows.RawSockaddrInet) net.IP {
	if sa.Family != windows.AF_INET {
		return nil
	}
	// sockaddr_in: Family(2) + Port(2) + Addr(4) — Addr в Data[1..1] (little-endian).
	// Data — [6]uint32; Addr — первые 4 байта Data[0] (но в little-endian это
	// байты 2..5 структуры). Проще:reinterpret через unsafe.
	type sockaddrInet4 struct {
		Family uint16
		Port   uint16
		Addr   [4]byte
	}
	p := (*sockaddrInet4)(unsafe.Pointer(&sa))
	return net.IP(p.Addr[:])
}

// rawSockaddrInet6ToIP извлекает IPv6-адрес из RawSockaddrInet (SOCKADDR_INET).
func rawSockaddrInet6ToIP(sa windows.RawSockaddrInet) net.IP {
	if sa.Family != windows.AF_INET6 {
		return nil
	}
	type sockaddrInet6 struct {
		Family uint16
		Port   uint16
		Flowinfo uint32
		Addr   [16]byte
		Scope_id uint32
	}
	p := (*sockaddrInet6)(unsafe.Pointer(&sa))
	return net.IP(p.Addr[:])
}