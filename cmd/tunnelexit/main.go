//go:build linux

// trn-tunnelexit — утилита проверки exit IP-шлюза TRN (Шаг A).
// Поднимает TUN + NAT на сервере, проверяет, что интерфейс и правила
// созданы, и (опционально) демонтирует настройку.
//
//	trn-tunnelexit            # setup + проверка конфигурации + teardown
//	trn-tunnelexit -selftest  # + реальный IP-пакет через NAT в интернет
//	trn-tunnelexit -keep      # setup + проверка, оставить шлюз поднятым
//	trn-tunnelexit -teardown  # только демонтировать настройку
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"trn/internal/tunnel"
)

func main() {
	keep := flag.Bool("keep", false, "оставить шлюз работать (блокироваться до Ctrl+C)")
	teardown := flag.Bool("teardown", false, "только демонтировать настройку")
	selftest := flag.Bool("selftest", false, "проверить реальный IP-пакет: TUN → NAT → интернет → TUN")
	target := flag.String("target", "1.1.1.1", "адрес для ICMP-проверки шлюза")
	tunName := flag.String("tun", "trn0", "имя TUN-интерфейса")
	tunCIDR := flag.String("cidr", tunnel.DefaultCIDR, "адрес/подсеть шлюза")
	ext := flag.String("ext", "ens3", "внешний интерфейс для NAT")
	flag.Parse()

	gw := tunnel.NewExitGateway(*tunName, *tunCIDR, *ext)

	if *teardown {
		gw.Teardown()
		fmt.Println("TEARDOWN done")
		return
	}

	log.Printf("setup exit gateway: tun=%s cidr=%s ext=%s", *tunName, *tunCIDR, *ext)
	if err := gw.Setup(); err != nil {
		log.Fatalf("SETUP FAILED: %v", err)
	}
	fmt.Println("SETUP ok")

	// Проверка: интерфейс поднят с адресом.
	out, _ := exec.Command("ip", "-4", "addr", "show", *tunName).Output()
	fmt.Printf("iface %s:\n%s", *tunName, indent(string(out)))
	if !strings.Contains(string(out), strings.Split(*tunCIDR, "/")[0]) {
		fmt.Println("WARN: адрес шлюза не найден на интерфейсе")
	}
	// Проверка: правило NAT.
	nat, _ := exec.Command("iptables", "-t", "nat", "-S", "POSTROUTING").Output()
	fmt.Printf("NAT POSTROUTING:\n%s", indent(string(nat)))
	if !strings.Contains(string(nat), "MASQUERADE") {
		fmt.Println("WARN: правило MASQUERADE не найдено")
		os.Exit(1)
	}
	// Проверка: форвардинг включён.
	fwd, _ := exec.Command("cat", "/proc/sys/net/ipv4/ip_forward").Output()
	fmt.Printf("ip_forward = %s", strings.TrimSpace(string(fwd)))
	if strings.TrimSpace(string(fwd)) != "1" {
		fmt.Println("WARN: ip_forward не включён")
		os.Exit(1)
	}

	// Реальная проверка: вложенный IP-пакет клиента (10.0.0.2) должен
	// пройти через TUN → форвардинг → MASQUERADE → интернет и вернуться.
	if *selftest {
		if err := runGatewaySelftest(gw, *target); err != nil {
			log.Printf("SELFTEST FAILED: %v", err)
			gw.Teardown()
			os.Exit(1)
		}
		log.Printf("SELFTEST SUCCESS: IP-пакет прошёл TUN → NAT → интернет → TUN")
	}

	if *keep {
		fmt.Println("Gateway left running. Ctrl+C для выхода (TUN исчезнет вместе с процессом).")
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		<-ch
	}
	gw.Teardown()
	fmt.Println("TEARDOWN done (настройка убрана, сервер чист)")
}

// runGatewaySelftest инжектит ICMP echo от виртуального клиента 10.0.0.2
// в TUN и ждёт echo reply из интернета. Проверяет весь путь exit-шлюза.
func runGatewaySelftest(gw *tunnel.ExitGateway, target string) error {
	clientIP := net.ParseIP(tunnel.DefaultClientIP).To4()
	dstIP := net.ParseIP(target).To4()
	if clientIP == nil || dstIP == nil {
		return fmt.Errorf("bad addresses (client=%v target=%q)", clientIP, target)
	}

	replies := make(chan []byte, 16)
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := gw.ReadPacket(buf)
			if err != nil {
				errCh <- err
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			replies <- pkt
		}
	}()

	const attempts = 3
	for attempt := 1; attempt <= attempts; attempt++ {
		seq := uint16(attempt)
		pkt := tunnel.BuildICMPEcho(clientIP, dstIP, 0x4242, seq, []byte("trn-exit-gateway-selftest"))
		if err := gw.WritePacket(pkt); err != nil {
			return fmt.Errorf("inject into tun: %w", err)
		}
		log.Printf("selftest: injected ICMP echo %s -> %s seq=%d (attempt %d/%d)",
			clientIP, dstIP, seq, attempt, attempts)

		deadline := time.After(3 * time.Second)
	wait:
		for {
			select {
			case pkt := <-replies:
				if ok, id, seq := tunnel.IsICMPEchoReply(pkt, dstIP, clientIP); ok {
					log.Printf("selftest: got reply: ICMP echo reply %s -> %s id=0x%04x seq=%d", dstIP, clientIP, id, seq)
					return nil
				}
			case err := <-errCh:
				return fmt.Errorf("read tun: %w", err)
			case <-deadline:
				break wait
			}
		}
	}
	return fmt.Errorf("no ICMP reply from %s after %d attempts (проверь firewall/ICMP)", target, attempts)
}

func indent(s string) string {
	if s == "" {
		return "    (пусто)\n"
	}
	return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ") + "\n"
}
