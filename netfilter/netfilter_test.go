package netfilter

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testFilter(t *testing.T, rules string, adBlock bool) *Filter {
	t.Helper()
	f := &Filter{adBlock: adBlock, nat: make(map[natKey]time.Time)}
	set := newDomainSet()
	parseAdData([]byte(rules), set)
	f.ads.Store(set)
	return f
}

func TestParseAdLine(t *testing.T) {
	cases := []struct {
		line string
		dom  string
		exc  bool
		ok   bool
	}{
		{"||ads.example.com^", "ads.example.com", false, true},
		{"||ads.example.com^$important", "ads.example.com", false, true},
		{"@@||good.example.com^", "good.example.com", true, true},
		{"0.0.0.0 tracker.example.com # comment", "tracker.example.com", false, true},
		{"127.0.0.1\tbad.example.net", "bad.example.net", false, true},
		{"*.wild.example.org", "wild.example.org", false, true},
		{"plain.example.io", "plain.example.io", false, true},
		{"||path.example.com/ad.js^", "", false, false},
		{"example.com##.banner", "", false, false},
		{"/^regex\\.example\\.com/", "", false, false},
		{"||*.example.com^", "", false, false},
		{"0.0.0.0 0.0.0.0", "", false, false},
		{"# comment", "", false, false},
		{"!", "", false, false},
	}
	for _, c := range cases {
		d, exc, ok := parseAdLine(c.line)
		if d != c.dom || exc != c.exc || ok != c.ok {
			t.Errorf("parseAdLine(%q) = (%q, %v, %v), want (%q, %v, %v)", c.line, d, exc, ok, c.dom, c.exc, c.ok)
		}
	}
}

func TestDomainSetBlocked(t *testing.T) {
	set := newDomainSet()
	parseAdData([]byte(`
# comment
||ads.example.com^
@@||good.ads.example.com^
*.wild.test
0.0.0.0 tracker.test
plain.test
||path.test/ad.js^
`), set)
	checks := map[string]bool{
		"ads.example.com":         true,
		"sub.ads.example.com":     true,
		"ADS.Example.COM.":        true,
		"good.ads.example.com":    false,
		"x.good.ads.example.com":  false,
		"notads.example.com":      false,
		"wild.test":               true,
		"a.b.wild.test":           true,
		"notwild.test":            false,
		"tracker.test":            true,
		"plain.test":              true,
		"sub.plain.test":          true,
		"plain.test.evil.com":     false,
		"path.test":               false,
	}
	for d, want := range checks {
		if got := set.blocked(d); got != want {
			t.Errorf("blocked(%q) = %v, want %v", d, got, want)
		}
	}
}

func TestEmbeddedAdList(t *testing.T) {
	set, err := parseEmbeddedAdSet()
	if err != nil {
		t.Fatalf("parseEmbeddedAdSet: %v", err)
	}
	if len(set.block) < 50000 {
		t.Fatalf("встроенный список слишком мал: %d доменов", len(set.block))
	}
}

func TestEmbeddedLocalPrefixes(t *testing.T) {
	pref := ParsePrefixes(ruCIDRsEmbedded)
	if len(pref) < 1000 {
		t.Fatalf("встроенный список подсетей RU слишком мал: %d", len(pref))
	}
	has := false
	for _, p := range pref {
		if !p.IsValid() || !p.Addr().Is4() {
			t.Fatalf("некорректный префикс: %v", p)
		}
		if p.String() == "5.8.0.0/16" || p.Addr().Is4() && p.Bits() > 0 {
			has = true
		}
	}
	if !has {
		t.Fatal("нет ни одного IPv4-префикса")
	}
	if got := len(LocalPrefixes("ru", "")); got != len(pref) {
		t.Fatalf("LocalPrefixes(ru) = %d, want %d", got, len(pref))
	}
	if got := LocalPrefixes("ZZ", ""); got != nil {
		t.Fatalf("LocalPrefixes(ZZ) = %v, want nil", got)
	}
}

func ip4(t *testing.T, s string) [4]byte {
	t.Helper()
	a := netip.MustParseAddr(s)
	if !a.Is4() {
		t.Fatalf("not IPv4: %s", s)
	}
	return a.As4()
}

// buildDNSQuery собирает DNS-запрос (A, RD=1).
func buildDNSQuery(id uint16, domain string) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], id)
	binary.BigEndian.PutUint16(q[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(q[4:6], 1)      // QDCOUNT
	for _, lab := range strings.Split(domain, ".") {
		q = append(q, byte(len(lab)))
		q = append(q, lab...)
	}
	q = append(q, 0, 0, 1, 0, 1) // QNAME end, QTYPE=A, QCLASS=IN
	return q
}

// buildUDP4 собирает IPv4/UDP-пакет с корректными контрольными суммами.
func buildUDP4(t *testing.T, src, dst string, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	s4, d4 := ip4(t, src), ip4(t, dst)
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	c := checksumPseudo(s4, d4, protoUDP, udp)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], c)

	ip := make([]byte, 20+len(udp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = protoUDP
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum16(ip[:20]))
	copy(ip[20:], udp)
	return ip
}

// buildTCP4 собирает IPv4/TCP SYN-пакет (без опций, окно 65535, seq=1).
func buildTCP4(t *testing.T, src, dst string, sport, dport uint16, flags byte) []byte {
	t.Helper()
	s4, d4 := ip4(t, src), ip4(t, dst)
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], 1)
	tcp[12] = 0x50 // data offset 5
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	binary.BigEndian.PutUint16(tcp[16:18], checksumPseudo(s4, d4, protoTCP, tcp))

	ip := make([]byte, 40)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = protoTCP
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum16(ip[:20]))
	copy(ip[20:], tcp)
	return ip
}

// verifyChecksums проверяет контрольные суммы IPv4 и UDP/TCP пакета.
func verifyChecksums(t *testing.T, pkt []byte) {
	t.Helper()
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		t.Fatalf("не IPv4: %v", pkt)
	}
	ihl := int(pkt[0]&0x0f) * 4
	if got := checksum16(pkt[:ihl]); got != 0 {
		t.Fatalf("плохая контрольная сумма IP: 0x%04x", got)
	}
	if int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
		t.Fatalf("total length %d != len %d", binary.BigEndian.Uint16(pkt[2:4]), len(pkt))
	}
	src := [4]byte(pkt[12:16])
	dst := [4]byte(pkt[16:20])
	payload := pkt[ihl:]
	switch pkt[9] {
	case protoUDP:
		ulen := int(binary.BigEndian.Uint16(payload[4:6]))
		if got := checksumPseudo(src, dst, protoUDP, payload[:ulen]); got != 0 {
			t.Fatalf("плохая контрольная сумма UDP: 0x%04x", got)
		}
	case protoTCP:
		if got := checksumPseudo(src, dst, protoTCP, payload); got != 0 {
			t.Fatalf("плохая контрольная сумма TCP: 0x%04x", got)
		}
	}
}

func TestIPv4ChecksumKnownVector(t *testing.T) {
	// Классический пример заголовка из RFC 1071/Википедии: контрольная сумма 0xb861.
	hdr := []byte{
		0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00,
		0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
	}
	if got := checksum16(hdr); got != 0xb861 {
		t.Fatalf("checksum16 = 0x%04x, want 0xb861", got)
	}
}

func TestFilterBlocksAdDNS(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	q := buildDNSQuery(0x1234, "ads.example.com")
	pkt := buildUDP4(t, ClientIP, VirtualDNS, 53000, 53, q)

	out, reply := f.ProcessOutbound(pkt)
	if out != nil {
		t.Fatalf("заблокированный запрос не должен уходить в сеть: %v", out)
	}
	if reply == nil {
		t.Fatal("нет локального ответа NXDOMAIN")
	}
	verifyChecksums(t, reply)
	src, dst := netip.AddrFrom4([4]byte(reply[12:16])), netip.AddrFrom4([4]byte(reply[16:20]))
	if src.String() != VirtualDNS || dst.String() != ClientIP {
		t.Fatalf("адреса ответа: %s -> %s", src, dst)
	}
	udp := reply[20:]
	if binary.BigEndian.Uint16(udp[0:2]) != 53 || binary.BigEndian.Uint16(udp[2:4]) != 53000 {
		t.Fatalf("порты ответа: %d -> %d", binary.BigEndian.Uint16(udp[0:2]), binary.BigEndian.Uint16(udp[2:4]))
	}
	dns := udp[8:]
	if binary.BigEndian.Uint16(dns[0:2]) != 0x1234 {
		t.Fatalf("ID ответа: 0x%04x", binary.BigEndian.Uint16(dns[0:2]))
	}
	flags := binary.BigEndian.Uint16(dns[2:4])
	if flags&0x8000 == 0 || flags&0x000f != 3 || flags&0x0100 == 0 || flags&0x0080 == 0 {
		t.Fatalf("флаги ответа: 0x%04x (ожидались QR, RD, RA, RCODE=3)", flags)
	}
	if binary.BigEndian.Uint16(dns[4:6]) != 1 || binary.BigEndian.Uint16(dns[6:8]) != 0 {
		t.Fatalf("счётчики ответа: QD=%d AN=%d", binary.BigEndian.Uint16(dns[4:6]), binary.BigEndian.Uint16(dns[6:8]))
	}
	// Вопрос должен совпадать с исходным.
	origDNS := pkt[28:]
	if string(dns[12:]) != string(origDNS[12:]) {
		t.Fatalf("секция вопроса ответа изменена:\n%x\n%x", dns[12:], origDNS[12:])
	}
	if f.BlockedCount() != 1 {
		t.Fatalf("BlockedCount = %d, want 1", f.BlockedCount())
	}
}

func TestFilterDNSNAT(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	q := buildDNSQuery(0xbeef, "example.org")
	pkt := buildUDP4(t, ClientIP, VirtualDNS, 40000, 53, q)

	out, reply := f.ProcessOutbound(pkt)
	if reply != nil || out == nil {
		t.Fatalf("разрешённый запрос должен уйти в сеть: out=%v reply=%v", out, reply)
	}
	verifyChecksums(t, out)
	if got := netip.AddrFrom4([4]byte(out[16:20])).String(); got != UpstreamDNS {
		t.Fatalf("dst после DNAT = %s, want %s", got, UpstreamDNS)
	}
	if string(out[28:]) != string(q) {
		t.Fatal("DNS-запрос изменён при DNAT")
	}

	// Ответ от UpstreamDNS должен прийти приложению от имени VirtualDNS.
	resp := buildDNSQuery(0xbeef, "example.org") // содержимое не важно для NAT
	respPkt := buildUDP4(t, UpstreamDNS, ClientIP, 53, 40000, resp)
	in := f.ProcessInbound(respPkt)
	verifyChecksums(t, in)
	if got := netip.AddrFrom4([4]byte(in[12:16])).String(); got != VirtualDNS {
		t.Fatalf("src после SNAT = %s, want %s", got, VirtualDNS)
	}
	if binary.BigEndian.Uint16(in[22:24]) != 40000 {
		t.Fatalf("dst port после SNAT = %d, want 40000", binary.BigEndian.Uint16(in[22:24]))
	}
	// Повторный ответ (привязка уже использована) не подменяется.
	again := f.ProcessInbound(respPkt)
	if got := netip.AddrFrom4([4]byte(again[12:16])).String(); got != UpstreamDNS {
		t.Fatalf("повторный ответ не должен подменяться: src=%s", got)
	}
	// Прямой ответ 1.1.1.1:53 на чужой порт не трогаем.
	direct := buildUDP4(t, UpstreamDNS, ClientIP, 53, 40001, resp)
	if got := f.ProcessInbound(direct); string(got) != string(direct) {
		t.Fatal("посторонний ответ DNS изменён")
	}
}

func TestFilterDirectDNSServer(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	// Запрос напрямую к 8.8.8.8: реклама блокируется от имени 8.8.8.8.
	blocked := buildUDP4(t, ClientIP, "8.8.8.8", 41000, 53, buildDNSQuery(7, "ads.example.com"))
	out, reply := f.ProcessOutbound(blocked)
	if out != nil || reply == nil {
		t.Fatalf("ожидался локальный ответ для рекламы: out=%v reply=%v", out, reply)
	}
	verifyChecksums(t, reply)
	if got := netip.AddrFrom4([4]byte(reply[12:16])).String(); got != "8.8.8.8" {
		t.Fatalf("src ответа = %s, want 8.8.8.8", got)
	}
	// Разрешённый запрос к 8.8.8.8 проходит без изменений.
	allowed := buildUDP4(t, ClientIP, "8.8.8.8", 41001, 53, buildDNSQuery(8, "example.org"))
	out2, reply2 := f.ProcessOutbound(allowed)
	if reply2 != nil || out2 == nil || string(out2) != string(allowed) {
		t.Fatal("разрешённый запрос к 8.8.8.8 не должен изменяться")
	}
}

func TestFilterAdBlockDisabled(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", false)
	q := buildDNSQuery(1, "ads.example.com")
	pkt := buildUDP4(t, ClientIP, VirtualDNS, 42000, 53, q)
	out, reply := f.ProcessOutbound(pkt)
	if reply != nil {
		t.Fatal("при выключенной блокировке ответ не должен форжиться")
	}
	if out == nil || netip.AddrFrom4([4]byte(out[16:20])).String() != UpstreamDNS {
		t.Fatalf("DNS NAT должен работать и без блокировки: out=%v", out)
	}
	verifyChecksums(t, out)
}

func TestFilterTCPDNSNAT(t *testing.T) {
	f := testFilter(t, "", true)
	syn := buildTCP4(t, ClientIP, VirtualDNS, 43000, 53, 0x02)
	out, reply := f.ProcessOutbound(syn)
	if reply != nil || out == nil {
		t.Fatalf("TCP SYN к VirtualDNS должен уйти в сеть: out=%v reply=%v", out, reply)
	}
	verifyChecksums(t, out)
	if got := netip.AddrFrom4([4]byte(out[16:20])).String(); got != UpstreamDNS {
		t.Fatalf("dst TCP после DNAT = %s", got)
	}
	synack := buildTCP4(t, UpstreamDNS, ClientIP, 53, 43000, 0x12)
	in := f.ProcessInbound(synack)
	verifyChecksums(t, in)
	if got := netip.AddrFrom4([4]byte(in[12:16])).String(); got != VirtualDNS {
		t.Fatalf("src TCP после SNAT = %s", got)
	}
}

func TestFilterNonDNSPassThrough(t *testing.T) {
	f := testFilter(t, "||ads.example.com^\n", true)
	q := buildDNSQuery(1, "ads.example.com")
	pkt := buildUDP4(t, ClientIP, "93.184.216.34", 44000, 443, q)
	out, reply := f.ProcessOutbound(pkt)
	if reply != nil || string(out) != string(pkt) {
		t.Fatal("не-DNS пакет не должен изменяться")
	}
	if got := f.ProcessInbound(pkt); string(got) != string(pkt) {
		t.Fatal("входящий не-DNS пакет не должен изменяться")
	}
}
