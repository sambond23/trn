package internal

import (
	"net"
	"testing"
	"time"
)

func TestPunchFormatRoundTrip(t *testing.T) {
	req := buildPunchRequest()
	if !isPunchRequest(req) {
		t.Fatal("punch request not recognized")
	}
	if isPunchReply(req) {
		t.Fatal("punch request mistaken for reply")
	}

	observed := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5678}
	rep := buildPunchReply(observed)
	if !isPunchReply(rep) {
		t.Fatal("punch reply not recognized")
	}
	if isPunchRequest(rep) {
		t.Fatal("punch reply mistaken for request")
	}
	if ep := parsePunchReply(rep); ep != "1.2.3.4:5678" {
		t.Fatalf("parsePunchReply = %q, want 1.2.3.4:5678", ep)
	}
}

func TestPunchNotConfusedWithTRN(t *testing.T) {
	// Пакеты TRN начинаются с Version=0x03; магия punch — 0x54... Столкновения быть не должно.
	trnLike := []byte{0x03, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A}
	if isPunchRequest(trnLike) || isPunchReply(trnLike) {
		t.Fatal("TRN-like packet mistaken for punch packet")
	}
	// Короткий мусор не должен распознаться.
	if isPunchRequest([]byte{0x54}) || isPunchReply([]byte{0x54, 0x52}) {
		t.Fatal("short garbage mistaken for punch packet")
	}
}

// TestPunchDiscoveryLoopback симулирует STUN-обмен на loopback: клиентский сокет
// шлёт запрос серверному, сервер отвечает наблюдаемым исходным адресом, клиент его разбирает.
func TestPunchDiscoveryLoopback(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	go func() {
		buf := make([]byte, 64)
		for {
			_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, raddr, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if isPunchRequest(buf[:n]) {
				_, _ = server.WriteToUDP(buildPunchReply(raddr), raddr)
			}
		}
	}()

	if _, err := client.WriteToUDP(buildPunchRequest(), server.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no punch reply: %v", err)
	}
	if ep := parsePunchReply(buf[:n]); ep != client.LocalAddr().String() {
		t.Fatalf("discovered endpoint = %q, want %q", ep, client.LocalAddr().String())
	}
}
