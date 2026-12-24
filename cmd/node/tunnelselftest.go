package main

import (
	"log"
	"net"
	"os"
	"time"

	"trn/internal"
	"trn/internal/tunnel"
)

// runTunnelIPSelftest проверяет IP-in-TRN туннель без TUN/Wintun и без
// админ-прав: синтетический ICMP-пакет от виртуального клиента 10.0.0.2
// уходит через TRN на exit-шлюз, инжектится в TUN, форвардится в интернет
// (NAT) и возвращается клиенту по маршруту сессии.
func runTunnelIPSelftest() {
	cli := internal.NewTRNClient(&internal.Config{
		BootstrapPort: internal.DefaultBootstrapPort,
		SeedPort:      internal.DefaultSeedPort,
	})
	if err := cli.Connect(); err != nil {
		fatalErr("[TunnelIP] connect: %v\n\nПроверьте доступность seed 2.26.197.80:50051.", err)
	}
	exitID, err := cli.SelectExit("")
	if err != nil {
		fatalErr("[TunnelIP] exit select: %v\n\nВ реестре нет exit-узлов.", err)
	}
	log.Printf("[TunnelIP] exit node %d selected", exitID)

	clientIP := net.ParseIP(tunnel.DefaultClientIP).To4()
	targetIP := net.ParseIP("1.1.1.1").To4()
	const attempts = 3
	for attempt := 1; attempt <= attempts; attempt++ {
		seq := uint16(attempt)
		inner := tunnel.BuildICMPEcho(clientIP, targetIP, 0x5151, seq, []byte("trn-ip-tunnel-selftest"))
		if err := cli.SendTunnelPacket(inner); err != nil {
			fatalErr("[TunnelIP] send: %v", err)
		}
		log.Printf("[TunnelIP] sent ICMP %s -> %s seq=%d (attempt %d/%d)",
			clientIP, targetIP, seq, attempt, attempts)

		deadline := time.After(4 * time.Second)
		for {
			select {
			case pkt := <-cli.TunnelPackets():
				ok, id, rseq := tunnel.IsICMPEchoReply(pkt, targetIP, clientIP)
				if ok {
					log.Printf("[TunnelIP] reply: ICMP echo reply %s -> %s id=0x%04x seq=%d (%d bytes)",
						targetIP, clientIP, id, rseq, len(pkt))
					log.Printf("[TunnelIP] SUCCESS: IP-пакет прошёл TRN (entry→mid→exit) → TUN → NAT → интернет и вернулся")
					return
				}
				log.Printf("[TunnelIP] ignoring non-matching packet (%d bytes)", len(pkt))
			case <-deadline:
				goto nextAttempt
			}
		}
	nextAttempt:
	}
	log.Printf("[TunnelIP] FAIL: no ICMP reply after %d attempts (проверь tunnel_exit на exit-узле и NAT)", attempts)
	os.Exit(1)
}
