package netfilter

import (
	"encoding/binary"
	"net/netip"
	"time"
)

const (
	// VirtualDNS — адрес DNS-сервера, который выдаётся TUN-интерфейсу
	// (Windows: netsh dnsservers, Android: VpnService.Builder.addDnsServer).
	// Реальные запросы к нему Go-ядро перенаправляет на UpstreamDNS через TRN,
	// а заблокированные рекламные домены получают NXDOMAIN локально.
	VirtualDNS = "10.200.0.53"
	// UpstreamDNS — настоящий DNS-сервер, доступный через exit-шлюз TRN.
	UpstreamDNS = "1.1.1.1"
	// ClientIP — виртуальный IP клиента в туннеле (tunnel.DefaultClientIP).
	ClientIP = "10.200.0.2"

	protoTCP = 6
	protoUDP = 17
	dnsPort  = 53

	// natTTL — сколько живёт привязка «клиентский порт → ответ от UpstreamDNS».
	natTTL = 60 * time.Second
)

var (
	virtualDNSAddr  = netip.MustParseAddr(VirtualDNS)
	upstreamDNSAddr = netip.MustParseAddr(UpstreamDNS)
	clientAddr      = netip.MustParseAddr(ClientIP)
)

// natKey — ключ NAT виртуального DNS: протокол и порт клиента.
type natKey struct {
	proto uint8
	port  uint16
}

// natRemember запоминает, что пакет клиента с портом port ушёл на UpstreamDNS.
func (f *Filter) natRemember(proto uint8, port uint16) {
	now := time.Now()
	f.natMu.Lock()
	if len(f.nat) > 64 {
		for k, exp := range f.nat {
			if !now.Before(exp) {
				delete(f.nat, k)
			}
		}
	}
	f.nat[natKey{proto, port}] = now.Add(natTTL)
	f.natMu.Unlock()
}

// natClaim проверяет, ждём ли мы ответ для порта port. Для UDP привязка
// одноразовая (ответ пришёл), для TCP продлевается (поток из нескольких пакетов).
func (f *Filter) natClaim(proto uint8, port uint16) bool {
	now := time.Now()
	key := natKey{proto, port}
	f.natMu.Lock()
	defer f.natMu.Unlock()
	exp, ok := f.nat[key]
	if !ok || !now.Before(exp) {
		if ok {
			delete(f.nat, key)
		}
		return false
	}
	if proto == protoTCP {
		f.nat[key] = now.Add(natTTL)
	} else {
		delete(f.nat, key)
	}
	return true
}

// sumBytes складывает 16-битные слова (ones' complement sum, RFC 1071).
func sumBytes(b []byte) uint32 {
	var s uint32
	for len(b) >= 2 {
		s += uint32(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

// foldSum сворачивает сумму к 16 битам (без инверсии).
func foldSum(s uint32) uint16 {
	for s > 0xffff {
		s = (s & 0xffff) + (s >> 16)
	}
	return uint16(s)
}

// checksum16 вычисляет контрольную сумму IPv4-заголовка (поле суммы = 0).
func checksum16(hdr []byte) uint16 {
	return ^foldSum(sumBytes(hdr))
}

// checksumPseudo вычисляет контрольную сумму TCP/UDP (поле суммы = 0).
func checksumPseudo(src, dst [4]byte, proto byte, seg []byte) uint16 {
	s := sumBytes(src[:]) + sumBytes(dst[:]) + uint32(proto) + uint32(len(seg)) + sumBytes(seg)
	return ^foldSum(s)
}

// rewriteIP возвращает копию IPv4-пакета с заменённым адресом источника
// и/или назначения (dst/src) и пересчитанными контрольными суммами IP и
// TCP/UDP. Пакет должен быть корректным IPv4 (проверяется вызывающим).
func rewriteIP(pkt []byte, ihl int, newSrc, newDst netip.Addr, changeSrc, changeDst bool) []byte {
	out := make([]byte, len(pkt))
	copy(out, pkt)
	if changeSrc {
		a := newSrc.As4()
		copy(out[12:16], a[:])
	}
	if changeDst {
		a := newDst.As4()
		copy(out[16:20], a[:])
	}
	out[10], out[11] = 0, 0
	binary.BigEndian.PutUint16(out[10:12], checksum16(out[:ihl]))
	src := [4]byte(out[12:16])
	dst := [4]byte(out[16:20])
	switch out[9] {
	case protoUDP:
		udp := out[ihl:]
		if len(udp) >= 8 {
			ulen := int(binary.BigEndian.Uint16(udp[4:6]))
			if ulen >= 8 && ulen <= len(udp) {
				udp[6], udp[7] = 0, 0
				c := checksumPseudo(src, dst, protoUDP, udp[:ulen])
				if c == 0 {
					c = 0xffff
				}
				binary.BigEndian.PutUint16(udp[6:8], c)
			}
		}
	case protoTCP:
		tcp := out[ihl:]
		if len(tcp) >= 20 {
			hlen := int(tcp[12]>>4) * 4
			if hlen >= 20 && hlen <= len(tcp) {
				tcp[16], tcp[17] = 0, 0
				binary.BigEndian.PutUint16(tcp[16:18], checksumPseudo(src, dst, protoTCP, tcp))
			}
		}
	}
	return out
}
