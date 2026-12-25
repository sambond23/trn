package netfilter

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options — настройки фильтра пакетов TUN.
type Options struct {
	// CacheDir — каталог для кэша списков (реклама, подсети страны). Пусто —
	// без дискового кэша и без фоновых сетевых обновлений (только встроенные данные).
	CacheDir string
	// AdBlock — блокировать рекламу и трекеры по DNS-запросам.
	AdBlock bool
}

// Filter обрабатывает IP-пакеты, проходящие через TUN:
//   - DNS-запросы к VirtualDNS перенаправляет на UpstreamDNS (NAT по порту)
//     и возвращает ответы приложению от имени VirtualDNS;
//   - DNS-запросы к любому серверу (UDP:53 и TCP:53) проверяет по списку
//     рекламы и на заблокированные домены отвечает NXDOMAIN локально,
//     не выпуская запрос в сеть;
//   - DNS-over-HTTPS/DoT к известным резолверам (порты 443/853: по IP и по
//     SNI в ClientHello) обрывает TCP RST — клиент откатывается на системный
//     DNS, который проходит под фильтром.
//
// Безопасен для одновременных вызовов ProcessOutbound и ProcessInbound
// (разные горутины насосов TUN).
type Filter struct {
	adBlock  bool
	cacheDir string

	ads     atomic.Pointer[domainSet]
	blocked atomic.Uint64

	natMu sync.Mutex
	nat   map[natKey]time.Time
}

// NewFilter создаёт фильтр и загружает список рекламы (кэш или встроенный).
// Сетевое обновление списка запускается отдельно через StartRefresh.
func NewFilter(opts Options) *Filter {
	if !opts.AdBlock {
		f := &Filter{cacheDir: opts.CacheDir, nat: make(map[natKey]time.Time)}
		f.ads.Store(newDomainSet())
		return f
	}
	f := newAdFilter(opts.CacheDir)
	f.adBlock = true
	f.nat = make(map[natKey]time.Time)
	return f
}

// zeroAddr — нулевой адрес-заглушка для неизменяемой стороны в rewriteIP.
func zeroAddr() netip.Addr { return netip.Addr{} }

// ProcessOutbound обрабатывает IPv4-пакет, вышедший из TUN (от приложения).
//
//   - out   — пакет для отправки в сеть TRN (nil = не отправлять);
//   - reply — пакет, который нужно сразу вернуть в TUN (например, NXDOMAIN
//     для заблокированного рекламного домена), или nil.
//
// Для DNS-запросов к VirtualDNS (UDP и TCP порт 53) адрес назначения
// подменяется на UpstreamDNS; для DNS-запросов к любому серверу
// (UDP:53 и TCP:53) проверяется список рекламы; DoH/DoT к известным
// резолверам (443/853) обрывается TCP RST.
func (f *Filter) ProcessOutbound(pkt []byte) (out, reply []byte) {
	if f == nil {
		return pkt, nil
	}
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return pkt, nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return pkt, nil
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return pkt, nil
	}
	pkt = pkt[:totalLen]
	frag := binary.BigEndian.Uint16(pkt[6:8])
	if frag&0x3fff != 0 {
		return pkt, nil // фрагменты не разбираем
	}
	proto := pkt[9]
	if proto != protoUDP && proto != protoTCP {
		return pkt, nil
	}
	dst := [4]byte(pkt[16:20])
	payload := pkt[ihl:]

	if proto == protoUDP {
		if len(payload) < 8 {
			return pkt, nil
		}
		udp := payload
		udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
		if udpLen < 8 || udpLen > len(udp) {
			return pkt, nil
		}
		udp = udp[:udpLen]
		sport := binary.BigEndian.Uint16(udp[0:2])
		dport := binary.BigEndian.Uint16(udp[2:4])
		if dport != dnsPort {
			return pkt, nil
		}
		isVirtual := dst == virtualDNSAddr.As4()
		// Блокировка рекламы: проверяем DNS-запрос к любому серверу.
		if f.adBlock && len(udp) > 8 {
			if q, ok := parseDNSQuery(udp[8:]); ok && f.isBlocked(q.domain) {
				f.blocked.Add(1)
				return nil, buildNXDOMAINReply(pkt, ihl, udp, q)
			}
		}
		if !isVirtual {
			return pkt, nil
		}
		f.natRemember(protoUDP, sport)
		return rewriteIP(pkt, ihl, zeroAddr(), upstreamDNSAddr, false, true), nil
	}

	// TCP: обрыв DoH/DoT к известным резолверам (RST), фильтрация DNS
	// поверх TCP:53 как для UDP, остальное — прозрачно.
	if len(payload) < 20 {
		return pkt, nil
	}
	sport := binary.BigEndian.Uint16(payload[0:2])
	dport := binary.BigEndian.Uint16(payload[2:4])

	if isBlockedDoH(netip.AddrFrom4(dst), dport) {
		f.blocked.Add(1)
		return nil, buildTCPReset(pkt, ihl, payload)
	}
	// DoH по имени хоста (Chrome/Firefox/Brave идут к резолверу через CDN):
	// режем по SNI в ClientHello, который может прийти в SYN (TFO) или
	// отдельным сегментом.
	if (dport == httpsPort || dport == doTPort) && len(payload) > 20 {
		if sni, ok := tlsClientHelloSNI(payload[20:]); ok && isBlockedDoHSNI(sni) {
			f.blocked.Add(1)
			return nil, buildTCPReset(pkt, ihl, payload)
		}
	}
	if dport == dnsPort {
		isVirtual := dst == virtualDNSAddr.As4()
		if f.adBlock && len(payload) > 22 {
			msgLen := int(binary.BigEndian.Uint16(payload[20:22]))
			if msgLen >= 12 && 22+msgLen <= len(payload) {
				if q, ok := parseDNSQuery(payload[22 : 22+msgLen]); ok && f.isBlocked(q.domain) {
					f.blocked.Add(1)
					return nil, buildNXDOMAINReplyTCP(pkt, ihl, payload, payload[22:22+msgLen], q)
				}
			}
		}
		if !isVirtual {
			return pkt, nil
		}
		f.natRemember(protoTCP, sport)
		return rewriteIP(pkt, ihl, zeroAddr(), upstreamDNSAddr, false, true), nil
	}
	return pkt, nil
}

// ProcessInbound обрабатывает IPv4-пакет, пришедший из TRN (ответ интернета),
// перед записью в TUN: ответы DNS от UpstreamDNS подменяются на VirtualDNS,
// чтобы совпасть с адресом сервера, к которому обращалось приложение.
func (f *Filter) ProcessInbound(pkt []byte) []byte {
	if f == nil {
		return pkt
	}
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return pkt
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return pkt
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl+8 || totalLen > len(pkt) {
		return pkt
	}
	pkt = pkt[:totalLen]
	frag := binary.BigEndian.Uint16(pkt[6:8])
	if frag&0x3fff != 0 {
		return pkt
	}
	proto := pkt[9]
	if proto != protoUDP && proto != protoTCP {
		return pkt
	}
	src := [4]byte(pkt[12:16])
	dst := [4]byte(pkt[16:20])
	if src != upstreamDNSAddr.As4() || dst != clientAddr.As4() {
		return pkt
	}
	payload := pkt[ihl:]
	if binary.BigEndian.Uint16(payload[0:2]) != dnsPort {
		return pkt
	}
	dport := binary.BigEndian.Uint16(payload[2:4])
	if !f.natClaim(proto, dport) {
		return pkt
	}
	return rewriteIP(pkt, ihl, virtualDNSAddr, zeroAddr(), true, false)
}

// dnsQuery — разобранный вопрос DNS-запроса.
type dnsQuery struct {
	domain      string
	questionEnd int    // смещение в DNS-сообщении сразу после QTYPE/QCLASS
	flags       uint16 // флаги заголовка запроса
}

// parseDNSQuery разбирает DNS-запрос (одно имя в секции вопросов).
func parseDNSQuery(msg []byte) (dnsQuery, bool) {
	if len(msg) < 12 {
		return dnsQuery{}, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 != 0 {
		return dnsQuery{}, false // это ответ, а не запрос
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return dnsQuery{}, false
	}
	off := 12
	var name strings.Builder
	for {
		if off >= len(msg) {
			return dnsQuery{}, false
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 {
			return dnsQuery{}, false // указатель сжатия в вопросе не поддерживаем
		}
		if l > 63 || off+l > len(msg) || name.Len()+l > 253 {
			return dnsQuery{}, false
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		for i := 0; i < l; i++ {
			c := msg[off+i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			name.WriteByte(c)
		}
		off += l
	}
	if off+4 > len(msg) {
		return dnsQuery{}, false
	}
	domain := name.String()
	if !validDomain(domain) {
		return dnsQuery{}, false
	}
	return dnsQuery{domain: domain, questionEnd: off + 4, flags: flags}, true
}

// buildNXDOMAINReply собирает IPv4/UDP-пакет с DNS-ответом NXDOMAIN от имени
// сервера, к которому обращалось приложение (dst из запроса), на адрес клиента.
func buildNXDOMAINReply(queryPkt []byte, ihl int, udp []byte, q dnsQuery) []byte {
	queryDNS := udp[8:]
	sport := binary.BigEndian.Uint16(udp[0:2])
	dport := binary.BigEndian.Uint16(udp[2:4])

	dns := make([]byte, q.questionEnd)
	copy(dns[0:2], queryDNS[0:2]) // ID транзакции
	// QR=1, opcode и RD из запроса, RA=1, RCODE=3 (NXDOMAIN)
	flags := uint16(0x8000|0x0080|0x0003) | (q.flags & 0x7900)
	binary.BigEndian.PutUint16(dns[2:4], flags)
	binary.BigEndian.PutUint16(dns[4:6], 1) // QDCOUNT
	// ANCOUNT, NSCOUNT, ARCOUNT = 0 (нули)
	copy(dns[12:q.questionEnd], queryDNS[12:q.questionEnd])

	udpOut := make([]byte, 8+len(dns))
	binary.BigEndian.PutUint16(udpOut[0:2], dport) // источник = порт DNS (53)
	binary.BigEndian.PutUint16(udpOut[2:4], sport) // назначение = порт клиента
	binary.BigEndian.PutUint16(udpOut[4:6], uint16(len(udpOut)))
	copy(udpOut[8:], dns)

	src := [4]byte(queryPkt[16:20]) // адрес DNS-сервера из запроса
	dst := [4]byte(queryPkt[12:16]) // адрес клиента

	ip := make([]byte, 20+len(udpOut))
	ip[0] = 0x45
	ip[1] = queryPkt[1] & 0xfc // TOS без ECN
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF
	ip[8] = 64
	ip[9] = protoUDP
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum16(ip[:20]))
	copy(ip[20:], udpOut)
	c := checksumPseudo(src, dst, protoUDP, udpOut)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(ip[20+6:20+8], c)
	return ip
}
