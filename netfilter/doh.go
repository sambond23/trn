package netfilter

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

const (
	httpsPort = 443
	doTPort   = 853 // DNS-over-TLS
)

// dohResolverIPs — адреса известных публичных DNS-резолверов (Cloudflare,
// Google, Quad9, Yandex.DNS, OpenDNS, AdGuard). Обращения к ним по DoH (443)
// и DoT (853) обрываются TCP RST: клиент откатывается на системный DNS
// (VirtualDNS), который проходит под фильтром рекламы. Без этого браузеры
// с «защищённым DNS» (Chrome, Firefox, Brave) получают IP рекламных доменов
// в обход фильтра. Побочный эффект: прямой доступ к этим адресам по 443/853
// тоже обрывается, но это адреса резолверов, а не сайтов.
var dohResolverIPs = map[string]bool{
	"1.1.1.1":         true, // Cloudflare
	"1.0.0.1":         true, // Cloudflare
	"8.8.8.8":         true, // Google
	"8.8.4.4":         true, // Google
	"9.9.9.9":         true, // Quad9
	"149.112.112.112": true, // Quad9
	"77.88.8.1":       true, // Yandex.DNS
	"77.88.8.2":       true, // Yandex.DNS
	"77.88.8.7":       true, // Yandex.DNS
	"77.88.8.8":       true, // Yandex.DNS
	"208.67.222.222":  true, // OpenDNS
	"208.67.220.220":  true, // OpenDNS
	"94.140.14.14":    true, // AdGuard DNS
	"94.140.15.15":    true, // AdGuard DNS
}

// isBlockedDoH сообщает, что dst:port — обращение к известному резолверу
// по DoH (443) или DoT (853).
func isBlockedDoH(dst netip.Addr, port uint16) bool {
	if !dst.Is4() || (port != httpsPort && port != doTPort) {
		return false
	}
	return dohResolverIPs[dst.String()]
}

// dohSNIs — SNI DoH-эндпоинтов. Браузеры ходят к резолверам по имени, а
// адреса Cloudflare — общий CDN (там же хостинг десятков тысяч сайтов),
// целиком заблокировать нельзя — обрываем по SNI в ClientHello.
var dohSNIs = map[string]bool{
	"cloudflare-dns.com":                    true,
	"dns.cloudflare.com":                    true,
	"chrome.cloudflare-dns.com":             true,
	"family.cloudflare-dns.com":             true,
	"security.cloudflare-dns.com":           true,
	"dns.google":                            true,
	"dns.google.com":                        true,
	"dns.quad9.net":                         true,
	"dns9.quad9.net":                        true,
	"common.dot.dns.yandex.net":             true,
	"dns.adguard.com":                       true,
	"dns.adguard-dns.com":                   true,
	"dns.nextdns.com":                       true,
	"doh.cleanbrowsing.org":                 true,
	"security-filter-dns.cleanbrowsing.org": true,
	"family-filter-dns.cleanbrowsing.org":   true,
}

// isBlockedDoHSNI сообщает, принадлежит ли SNI известному DoH-эндпоинту.
func isBlockedDoHSNI(sni string) bool { return dohSNIs[strings.ToLower(sni)] }

// tlsClientHelloSNI извлекает server_name (SNI) из TLS ClientHello.
// ok=false, если payload — не ClientHello или без SNI. Разбирается первая
// TLS-запись: ClientHello c SNI обычно умещается в один сегмент, разрезанные
// записи — редкий случай (в таком случае SNI не извлечён, соединение пройдёт).
func tlsClientHelloSNI(payload []byte) (sni string, ok bool) {
	if len(payload) < 5 || payload[0] != 0x16 { // handshake record
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recLen < 4 || 5+recLen > len(payload) {
		return "", false
	}
	hs := payload[5 : 5+recLen]
	if hs[0] != 0x01 { // client_hello
		return "", false
	}
	body := hs[4:]
	if len(body) < 35 {
		return "", false
	}
	off := 2 + 32 // client_version + random
	sidLen := int(body[off])
	off += 1 + sidLen
	if off+2 > len(body) {
		return "", false
	}
	cipherLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2 + cipherLen
	if off+1 > len(body) {
		return "", false
	}
	compLen := int(body[off])
	off += 1 + compLen
	if off+2 > len(body) {
		return "", false
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	end := off + extTotal
	if end > len(body) {
		end = len(body)
	}
	for off+4 <= end {
		extType := int(binary.BigEndian.Uint16(body[off : off+2]))
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		dataOff := off + 4
		if dataOff+extLen > len(body) {
			break
		}
		off = dataOff + extLen
		if extType != 0 { // 0 = server_name
			continue
		}
		e := body[dataOff : dataOff+extLen]
		// server_name: uint16 длина списка, затем записи:
		// uint8 тип (0 = host_name), uint16 длина, байты имени.
		if len(e) >= 5 && e[2] == 0 {
			nameLen := int(binary.BigEndian.Uint16(e[3:5]))
			if 5+nameLen <= len(e) {
				return strings.ToLower(string(e[5 : 5+nameLen])), true
			}
		}
		return "", false
	}
	return "", false
}

// buildTCPReset собирает IPv4/TCP RST+ACK «от имени» сервера, к которому
// обращался пакет (его адрес и порт становятся источниками), на адрес
// клиента. Для SYN ack = seq+1 — ядро принимает сброс в состоянии SYN-SENT;
// для прочих пакетов ack = 0. Пакет возвращается в TUN (reply), клиент
// мгновенно получает «connection reset» и откатывается на системный DNS.
func buildTCPReset(queryPkt []byte, ihl int, tcp []byte) []byte {
	sport := binary.BigEndian.Uint16(tcp[2:4])
	dport := binary.BigEndian.Uint16(tcp[0:2])
	ack := uint32(0)
	if tcp[13]&0x02 != 0 { // SYN
		ack = binary.BigEndian.Uint32(tcp[4:8]) + 1
	}
	seg := make([]byte, 20)
	binary.BigEndian.PutUint16(seg[0:2], sport)
	binary.BigEndian.PutUint16(seg[2:4], dport)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12] = 5 << 4 // data offset
	seg[13] = 0x14   // RST|ACK

	src := [4]byte(queryPkt[16:20])
	dst := [4]byte(queryPkt[12:16])
	ip := make([]byte, 20+len(seg))
	ip[0] = 0x45
	ip[1] = queryPkt[1] & 0xfc
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = protoTCP
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum16(ip[:20]))
	copy(ip[20:], seg)
	c := checksumPseudo(src, dst, protoTCP, seg)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(ip[20+16:20+18], c)
	return ip
}

// buildNXDOMAINReplyTCP собирает IPv4/TCP-пакет с DNS-ответом NXDOMAIN на
// TCP DNS-запрос (префикс — 2 байта длины сообщения). Номера последовательности
// выводятся из запроса: seq сервера = ack клиента - 1 (сервер отправил только
// SYN-ACK), ack = seq клиента + длина данных запроса.
func buildNXDOMAINReplyTCP(queryPkt []byte, ihl int, tcp []byte, dns []byte, q dnsQuery) []byte {
	sport := binary.BigEndian.Uint16(tcp[2:4])
	dport := binary.BigEndian.Uint16(tcp[0:2])

	answer := make([]byte, q.questionEnd)
	copy(answer[0:2], dns[0:2]) // ID транзакции
	// QR=1, opcode и RD из запроса, RA=1, RCODE=3 (NXDOMAIN)
	flags := uint16(0x8000|0x0080|0x0003) | (q.flags & 0x7900)
	binary.BigEndian.PutUint16(answer[2:4], flags)
	binary.BigEndian.PutUint16(answer[4:6], 1) // QDCOUNT
	copy(answer[12:q.questionEnd], dns[12:q.questionEnd])

	seg := make([]byte, 20+2+len(answer))
	binary.BigEndian.PutUint16(seg[0:2], dport) // источник = порт DNS (53)
	binary.BigEndian.PutUint16(seg[2:4], sport)
	binary.BigEndian.PutUint32(seg[4:8], binary.BigEndian.Uint32(tcp[8:12])-1)
	binary.BigEndian.PutUint32(seg[8:12], binary.BigEndian.Uint32(tcp[4:8])+uint32(len(seg)-20))
	seg[12] = 5 << 4
	seg[13] = 0x18 // PSH|ACK
	binary.BigEndian.PutUint16(seg[14:16], 65535)
	binary.BigEndian.PutUint16(seg[20:22], uint16(len(answer)))
	copy(seg[22:], answer)

	src := [4]byte(queryPkt[16:20])
	dst := [4]byte(queryPkt[12:16])
	ip := make([]byte, 20+len(seg))
	ip[0] = 0x45
	ip[1] = queryPkt[1] & 0xfc
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = protoTCP
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum16(ip[:20]))
	copy(ip[20:], seg)
	c := checksumPseudo(src, dst, protoTCP, seg)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(ip[20+16:20+18], c)
	return ip
}
