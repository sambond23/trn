// Package tunnel — IP-in-TRN туннель: основа VPN-приложения TRN.
//
// Идея (как у WireGuard / v2RayTun, но транспорт — сеть TRN):
//
//	[Приложения] → [TUN-адаптер Wintun] → клиент читает IP-пакеты
//	     → заворачивает в туннельный пакет → по сети TRN (entry→mid→exit)
//	     → exit-шлюз разворачивает и форвардит IP-пакет в интернет (с NAT)
//	     → ответ приходит на exit → заворачивается обратно → по TRN клиенту
//	     → клиент пишет ответ в TUN → приложение получает.
//
// Ключевое отличие от SOCKS5/байтовых стримов: туннелируются ЦЕЛЫЕ IP-пакеты
// (как в WireGuard), а не байтовый поток. Поэтому надёжность доставки
// обеспечивает сам вложенный TCP (потерянный пакет = потерянный IP-пакет,
// TCP ретранслирует его end-to-end) — туннельному слою не нужна собственная
// ретрансляция для TCP-трафика. Это и есть причина, почему предыдущий
// байтовый SOCKS5-мост «мылил» под нагрузкой, а пакетный туннель — нет.
//
// Формат туннельного пакета (внутри полезной нагрузки TRN-пакета):
//
//	[0]      magic/version (0x74 = 't', TRN tunnel v1)
//	[1]      type: 1=data (вложенный IP-пакет клиент→exit),
//	                   2=return (вложенный IP-пакет exit→клиент)
//	[2:4]    flowID (uint16 BE) — зарезервировано для мультиплексирования
//	[4:6]    proto (uint16 BE) — Ethernet-protocol вложенного пакета (0x0800 IPv4)
//	[6:]     вложенный IP-пакет (без link-layer заголовка)
//
// MTU: вложенный IP-пакет ограничен типичным TUN MTU (1280 — стандарт для
// IPv6-совместимых туннелей), чтобы внешний пакет влазил в один UDP-датаграмм
// (1500) с учётом трёх слоёв шифрования TRN.
package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	// Magic — первый байт туннельного пакета (версия формата).
	Magic = 0x74

	// Типы туннельных пакетов.
	TypeData   byte = 1 // клиент → exit: вложенный IP-пакет от приложения
	TypeReturn byte = 2 // exit → клиент: вложенный IP-пакет (ответ из интернета)

	// HeaderLen — размер заголовка туннельного пакета (без вложенного IP).
	HeaderLen = 6

	// ProtoIPv4 — Ethernet-protocol number для вложенного IPv4.
	ProtoIPv4 uint16 = 0x0800

	// DefaultMTU — рекомендуемый MTU TUN-интерфейса. 1280 — стандартный
	// IPv6-совместимый минимум: внешний пакет (заголовки TRN + три слоя
	// шифрования + tunnel-заголовок) гарантированно влазит в UDP 1500.
	DefaultMTU = 1280

	// MaxOverlay — максимальный размер полезной нагрузки TRN-пакета; туннельный
	// пакет (заголовок + вложенный IP) не должен его превышать без фрагментации.
	MaxOverlay = 1400

	// DefaultCIDR и DefaultClientIP — туннельная подсеть exit-шлюза и
	// виртуальный IP клиента в ней. Выбрана 10.200.0.0/24, а НЕ 10.0.0.0/24:
	// 10.0.0.1 часто занят физическим шлюзом облачного провайдера (у нашего
	// seed-сервера default via 10.0.0.1 dev ens3 — конфликт ломает сеть хоста).
	DefaultCIDR     = "10.200.0.1/24"
	DefaultClientIP = "10.200.0.2"
)

// Packet — туннельный пакет: заголовок + вложенный IP-пакет.
type Packet struct {
	Type   byte   // TypeData / TypeReturn
	FlowID uint16 // зарезервировано для мультиплексирования
	Proto  uint16 // протокол вложенного пакета (ProtoIPv4)
	Inner  []byte // вложенный IP-пакет (без link-layer)
}

// Marshal сериализует туннельный пакет в байты (для передачи через TRN).
func (p *Packet) Marshal() []byte {
	buf := make([]byte, HeaderLen+len(p.Inner))
	buf[0] = Magic
	buf[1] = p.Type
	binary.BigEndian.PutUint16(buf[2:4], p.FlowID)
	binary.BigEndian.PutUint16(buf[4:6], p.Proto)
	copy(buf[HeaderLen:], p.Inner)
	return buf
}

// UnmarshalPacket разбирает байты в туннельный пакет.
func UnmarshalPacket(data []byte) (*Packet, error) {
	if len(data) < HeaderLen {
		return nil, io.ErrShortBuffer
	}
	if data[0] != Magic {
		return nil, errors.New("tunnel: bad magic/version")
	}
	if data[1] != TypeData && data[1] != TypeReturn {
		return nil, errors.New("tunnel: bad type")
	}
	proto := binary.BigEndian.Uint16(data[4:6])
	if proto != ProtoIPv4 {
		return nil, errors.New("tunnel: only IPv4 inner supported for now")
	}
	return &Packet{
		Type:   data[1],
		FlowID: binary.BigEndian.Uint16(data[2:4]),
		Proto:  proto,
		Inner:  data[HeaderLen:],
	}, nil
}

// MaxInnerSize — максимальный размер вложенного IP-пакета, чтобы весь
// туннельный пакет влазил в один TRN/UDP-датаграмм (MaxOverlay - HeaderLen).
func MaxInnerSize() int { return MaxOverlay - HeaderLen }
