package netfilter

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// buildTCP4P собирает IPv4/TCP-пакет с произвольным payload и seq/ack.
func buildTCP4P(t *testing.T, src, dst string, sport, dport uint16, flags byte, seq, ack uint32, data []byte) []byte {
	t.Helper()
	s4, d4 := ip4(t, src), ip4(t, dst)
	tcp := make([]byte, 20+len(data))
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50 // data offset 5
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], data)
	binary.BigEndian.PutUint16(tcp[16:18], checksumPseudo(s4, d4, protoTCP, tcp))

	ip := make([]byte, 20+len(tcp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = protoTCP
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum16(ip[:20]))
	copy(ip[20:], tcp)
	return ip
}

// buildClientHello собирает минимальный TLS ClientHello с указанным SNI.
func buildClientHello(sni string) []byte {
	name := []byte(sni)
	sniList := make([]byte, 5+len(name))
	binary.BigEndian.PutUint16(sniList[0:2], uint16(3+len(name)))
	sniList[2] = 0 // host_name
	binary.BigEndian.PutUint16(sniList[3:5], uint16(len(name)))
	copy(sniList[5:], name)
	sniExt := make([]byte, 4+len(sniList))
	binary.BigEndian.PutUint16(sniExt[0:2], 0) // server_name
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(len(sniList)))
	copy(sniExt[4:], sniList)

	var body []byte
	body = append(body, 0x03, 0x03)                         // client_version
	body = append(body, make([]byte, 32)...)                // random
	body = append(body, 0x00)                               // session_id length = 0
	body = append(body, 0x00, 0x04, 0x00, 0x9c, 0x00, 0x2f) // 2 cipher suites
	body = append(body, 0x01, 0x00)                         // compression: null
	body = append(body, byte(len(sniExt)>>8), byte(len(sniExt)))
	body = append(body, sniExt...)

	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// tcpData собирает TCP-сегмент с DNS-сообщением под 2-байтным префиксом длины.
func tcpData(q []byte) []byte {
	d := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(d[0:2], uint16(len(q)))
	copy(d[2:], q)
	return d
}

func TestDoHResolverIPBlocked(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	for _, dst := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "77.88.8.8"} {
		syn := buildTCP4P(t, ClientIP, dst, 51000, 443, 0x02, 1000, 0, nil)
		out, reply := f.ProcessOutbound(syn)
		if out != nil || reply == nil {
			t.Fatalf("%s:443 должен обрываться RST: out=%v reply=%v", dst, out, reply)
		}
		verifyChecksums(t, reply)
		if got := netip.AddrFrom4([4]byte(reply[12:16])).String(); got != dst {
			t.Fatalf("RST src = %s, want %s", got, dst)
		}
		if got := netip.AddrFrom4([4]byte(reply[16:20])).String(); got != ClientIP {
			t.Fatalf("RST dst = %s, want %s", got, ClientIP)
		}
		if reply[33] != 0x14 { // RST|ACK
			t.Fatalf("флаги RST = 0x%02x, want 0x14", reply[33])
		}
		if got := binary.BigEndian.Uint32(reply[28:32]); got != 1001 {
			t.Fatalf("RST ack = %d, want 1001 (seq SYN + 1)", got)
		}
	}
	// DoT (853).
	dot := buildTCP4P(t, ClientIP, "8.8.4.4", 51001, 853, 0x02, 7, 0, nil)
	out, reply := f.ProcessOutbound(dot)
	if out != nil || reply == nil {
		t.Fatal("DoT к 8.8.4.4:853 должен обрываться RST")
	}
	verifyChecksums(t, reply)
	if reply[33] != 0x14 {
		t.Fatalf("флаги RST = 0x%02x, want 0x14", reply[33])
	}
}

func TestDoHNonResolverPasses(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	// 443/853 к обычному хосту не трогаем.
	syn := buildTCP4P(t, ClientIP, "93.184.216.34", 51002, 443, 0x02, 1, 0, nil)
	out, reply := f.ProcessOutbound(syn)
	if reply != nil || string(out) != string(syn) {
		t.Fatal("443 к неизвестному резолверу не должен обрываться")
	}
	// Виртуальный DNS по 443 — не DNS-фильтрация, но и не RST.
	syn2 := buildTCP4P(t, ClientIP, VirtualDNS, 51003, 443, 0x02, 2, 0, nil)
	out2, reply2 := f.ProcessOutbound(syn2)
	if reply2 != nil || string(out2) != string(syn2) {
		t.Fatal("443 к VirtualDNS не должен обрываться")
	}
}

func TestDoHSNIBlocked(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	// Адрес Cloudflare CDN (общий с сайтами) + SNI cloudflare-dns.com → RST.
	ch := buildClientHello("cloudflare-dns.com")
	pkt := buildTCP4P(t, ClientIP, "104.16.248.249", 51004, 443, 0x18, 100, 1, ch)
	out, reply := f.ProcessOutbound(pkt)
	if out != nil || reply == nil {
		t.Fatalf("DoH с SNI cloudflare-dns.com должен обрываться: out=%v reply=%v", out, reply)
	}
	verifyChecksums(t, reply)
	if reply[33] != 0x14 {
		t.Fatalf("флаги RST = 0x%02x, want 0x14", reply[33])
	}
	// Обычный SNI на том же адресе проходит.
	ch2 := buildClientHello("www.example.com")
	pkt2 := buildTCP4P(t, ClientIP, "104.16.248.249", 51005, 443, 0x18, 101, 1, ch2)
	out2, reply2 := f.ProcessOutbound(pkt2)
	if reply2 != nil || string(out2) != string(pkt2) {
		t.Fatal("ClientHello с обычным SNI не должен обрываться")
	}
	// DoH по DoT-порту к неизвестному IP тоже режется по SNI.
	ch3 := buildClientHello("dns.google")
	pkt3 := buildTCP4P(t, ClientIP, "203.0.113.5", 51006, 853, 0x18, 102, 1, ch3)
	out3, reply3 := f.ProcessOutbound(pkt3)
	if out3 != nil || reply3 == nil {
		t.Fatal("DoT с SNI dns.google должен обрываться")
	}
	verifyChecksums(t, reply3)
}

func TestTLSClientHelloSNIParse(t *testing.T) {
	sni, ok := tlsClientHelloSNI(buildClientHello("DNS.Google"))
	if !ok || sni != "dns.google" {
		t.Fatalf("sni=%q ok=%v, want dns.google/true", sni, ok)
	}
	if _, ok := tlsClientHelloSNI([]byte("not tls at all")); ok {
		t.Fatal("мусор не должен разбираться как ClientHello")
	}
	if _, ok := tlsClientHelloSNI(buildClientHello("")[:10]); ok {
		t.Fatal("обрезанный ClientHello не должен парситься")
	}
}

func TestTCPDNSBlocked(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	q := buildDNSQuery(0x1234, "ads.example.com")
	// Запрос к VirtualDNS:53 после рукопожатия (ack клиента = serverISN+1 = 1).
	pkt := buildTCP4P(t, ClientIP, VirtualDNS, 52000, 53, 0x18, 500, 1, tcpData(q))
	out, reply := f.ProcessOutbound(pkt)
	if out != nil || reply == nil {
		t.Fatalf("TCP DNS рекламы должен получить NXDOMAIN: out=%v reply=%v", out, reply)
	}
	verifyChecksums(t, reply)
	tcp := reply[20:]
	if got := netip.AddrFrom4([4]byte(reply[12:16])).String(); got != VirtualDNS {
		t.Fatalf("NXDOMAIN src = %s, want %s", got, VirtualDNS)
	}
	if got := netip.AddrFrom4([4]byte(reply[16:20])).String(); got != ClientIP {
		t.Fatalf("NXDOMAIN dst = %s, want %s", got, ClientIP)
	}
	if got := binary.BigEndian.Uint32(tcp[4:8]); got != 0 {
		t.Fatalf("seq ответа = %d, want 0 (ack клиента - 1)", got)
	}
	if got := binary.BigEndian.Uint32(tcp[8:12]); got != 500+uint32(len(tcpData(q))) {
		t.Fatalf("ack ответа = %d, want %d", got, 500+len(tcpData(q)))
	}
	if got := int(binary.BigEndian.Uint16(tcp[20:22])); got != len(q) {
		t.Fatalf("длина DNS-сообщения = %d, want %d", got, len(q))
	}
	if rcode := binary.BigEndian.Uint16(tcp[24:26]) & 0x0f; rcode != 3 {
		t.Fatalf("RCODE = %d, want 3 (NXDOMAIN)", rcode)
	}
	// Разрешённый TCP DNS к VirtualDNS уходит в сеть (NAT).
	q2 := buildDNSQuery(0x4321, "example.org")
	pkt2 := buildTCP4P(t, ClientIP, VirtualDNS, 52001, 53, 0x18, 600, 1, tcpData(q2))
	out2, reply2 := f.ProcessOutbound(pkt2)
	if reply2 != nil || out2 == nil {
		t.Fatalf("разрешённый TCP DNS должен уйти в сеть: out=%v reply=%v", out2, reply2)
	}
	verifyChecksums(t, out2)
	if got := netip.AddrFrom4([4]byte(out2[16:20])).String(); got != UpstreamDNS {
		t.Fatalf("dst после DNAT = %s, want %s", got, UpstreamDNS)
	}
}

func TestTCPDNSToExternalServer(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	// Рекламный домен через TCP к внешнему серверу — NXDOMAIN от его имени.
	q := buildDNSQuery(9, "ads.example.com")
	pkt := buildTCP4P(t, ClientIP, "8.8.8.8", 52002, 53, 0x18, 10, 1, tcpData(q))
	out, reply := f.ProcessOutbound(pkt)
	if out != nil || reply == nil {
		t.Fatal("TCP DNS рекламы у внешнего сервера должен получить NXDOMAIN")
	}
	verifyChecksums(t, reply)
	if got := netip.AddrFrom4([4]byte(reply[12:16])).String(); got != "8.8.8.8" {
		t.Fatalf("NXDOMAIN src = %s, want 8.8.8.8", got)
	}
	// Разрешённый запрос проходит без изменений (8.8.8.8:53 — не 443/853).
	q2 := buildDNSQuery(10, "example.org")
	pkt2 := buildTCP4P(t, ClientIP, "8.8.8.8", 52003, 53, 0x18, 11, 1, tcpData(q2))
	out2, reply2 := f.ProcessOutbound(pkt2)
	if reply2 != nil || string(out2) != string(pkt2) {
		t.Fatal("разрешённый TCP DNS у внешнего сервера не должен изменяться")
	}
}
