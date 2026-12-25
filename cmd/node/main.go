// trn — единый бинарник сети TRN.
//
//	trn.exe                        режим узла: 3 узла в одном процессе
//	                               (entry/mid/exit, одно окно)
//	trn.exe --single               режим узла: один узел (сервер / одна машина)
//	trn.exe --message "текст"      клиентский режим: отправить сообщение,
//	                              дождаться ответа и завершиться
//	trn.exe --chat                 клиентский режим: интерактивный ввод
//	trn.exe --config=file.yaml     явный конфиг (иначе configs/node.yaml,
//	                              если существует, иначе значения по умолчанию)
//
// Узел и клиент — это одна программа: узел сам является и сервером
// (слушает порты, маршрутизирует, отдаёт реестр), и клиентом сети
// (подключается к другим узлам). Клиентский режим (--message/--chat) —
// это приложение пользователя, генерирующее трафик через сеть.
package main

import (
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"trn/internal"
	"trn/mobile"

	"golang.org/x/net/proxy"
)

// fatalErr печатает ошибку, в интерактивном режиме ждёт Enter (чтобы окно не закрылось),
// и выходит с кодом 1.
func fatalErr(format string, args ...any) {
	log.Printf(format, args...)
	if runtime.GOOS == "windows" {
		var fi, _ = os.Stderr.Stat()
		if fi != nil && (fi.Mode()&os.ModeCharDevice) != 0 {
			log.Printf("Нажмите Enter для выхода...")
			var buf [1]byte
			os.Stdin.Read(buf[:])
		}
	}
	os.Exit(1)
}

func main() {
	configPath := flag.String("config", "", "путь к конфигу (по умолчанию configs/node.yaml, если есть, иначе значения по умолчанию)")
	message := flag.String("message", "", "клиентский режим: отправить одно сообщение и дождаться ответа")
	chat := flag.Bool("chat", false, "клиентский режим: интерактивный ввод сообщений")
	wait := flag.Duration("wait", 10*time.Second, "время ожидания ответа в режиме --message")
	tunnelEcho := flag.Bool("tunnel-echo", false, "тест туннеля M1: эхо-стрим через TRN (без внешней сети)")
	tunnelHTTP := flag.String("tunnel-http", "", "тест туннеля M2: HTTP GET через туннель TRN, формат host:port")
	mobileSelftest := flag.Bool("mobile-selftest", false, "самопроверка gomobile-API (пакет mobile): connect/sendTest/status/disconnect")
	socks5Selftest := flag.Bool("socks5-selftest", false, "самопроверка SOCKS5→TRN моста: HTTP GET через мост в интернет")
	socks5Addr := flag.String("socks5", "", "постоянный SOCKS5→TRN прокси на указанном адресе (напр. 127.0.0.1:1080) — трафик приложений через TRN")
	tunnelIPSelftest := flag.Bool("tunnel-ip-selftest", false, "самопроверка IP-in-TRN туннеля: ICMP-пакет через TRN → exit TUN+NAT → интернет")
	vpnMode := flag.Bool("vpn", false, "VPN-режим (Windows x64): весь трафик системы через TRN (Wintun TUN); нужны права администратора")
	vpnDuration := flag.Duration("vpn-duration", 0, "длительность VPN-сессии (0 = до Ctrl+C); удобно для автотестов")
	adBlock := flag.Bool("adblock", true, "VPN-режим: блокировать рекламу и трекеры (DNS-фильтр, NXDOMAIN)")
	bypassLocal := flag.Bool("bypass-local", true, "VPN-режим: местные сайты и сервисы — напрямую, с реального IP")
	localCountry := flag.String("local-country", "RU", "VPN-режим: страна проживания для --bypass-local (ISO 3166-1 alpha-2, напр. RU)")
	singleNode := flag.Bool("single", false, "режим узла: запустить один узел вместо трёх (по умолчанию — три узла в одном процессе)")
	flag.Parse()

	cfg := loadConfig(*configPath)

	if *vpnMode {
		runVPN(cfg, *vpnDuration, *adBlock, *bypassLocal, *localCountry)
		return
	}
	if *tunnelIPSelftest {
		runTunnelIPSelftest()
		return
	}
	if *socks5Addr != "" {
		runSocks5Proxy(*socks5Addr)
		return
	}
	if *socks5Selftest {
		runSocks5Selftest()
		return
	}
	if *mobileSelftest {
		runMobileSelftest()
		return
	}
	if *tunnelEcho {
		runWithTimeout(60*time.Second, func() { runTunnelEcho(cfg) })
		return
	}
	if *tunnelHTTP != "" {
		target := *tunnelHTTP
		runWithTimeout(60*time.Second, func() { runTunnelHTTP(cfg, target) })
		return
	}
	if *message != "" || *chat {
		runClientMode(cfg, *message, *chat, *wait)
		return
	}
	runNodeMode(cfg, *singleNode)
}

// runWithTimeout выполняет fn в горутине и обрывает тест по таймауту,
// чтобы зависший стрим не висел вечно.
func runWithTimeout(d time.Duration, fn func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(d):
		log.Printf("[Tunnel] TIMEOUT after %s", d)
		os.Exit(2)
	}
}

// loadConfig: явный путь — обязателен; без пути — configs/node.yaml,
// если существует, иначе чисто встроенные значения по умолчанию
// (zero-config запуск).
func loadConfig(path string) *internal.Config {
	if path == "" {
		if _, err := os.Stat("configs/node.yaml"); err == nil {
			path = "configs/node.yaml"
		}
	}
	cfg, err := internal.LoadConfig(path)
	if err != nil {
		fatalErr("config load: %v", err)
	}
	return cfg
}

// runNodeMode — режим узла: один бинарник поднимает три узла в одном
// процессе (горутины, одно окно). Логика узлов не меняется: они координуются
// через встречный порт (bootstrap), gossip и seed ровно как раньше, — просто
// все три живут в одном процессе. Флаг --single запускает один узел.
func runNodeMode(cfg *internal.Config, single bool) {
	count := 3
	if single {
		count = 1
	}
	if count > 1 {
		log.Printf("[TRN] запуск %d узлов в одном процессе (одно окно)...", count)
	}
	for i := 0; i < count; i++ {
		nodeCfg := *cfg    // каждому узлу — своя копия конфига
		nodeCfg.NodeID = 0 // случайный уникальный ID (иная идентичность, сертификат в памяти)
		if i > 0 {
			// Фиксированные порты из конфига занимает только первый узел;
			// следующим сдвигаем их, чтобы узлы в одном процессе не
			// конфликтовали (:50051/:4433 → :50052/:4434 → :50053/:4435).
			// Пустые значения остаются пустыми — порты выбирает ОС.
			nodeCfg.GrpcListen = offsetListenPort(cfg.GrpcListen, i)
			nodeCfg.Listen = offsetListenPort(cfg.Listen, i)
		}
		node := internal.NewUniversalNode(&nodeCfg)
		if err := node.Start(); err != nil {
			fatalErr("node %d start: %v", i+1, err)
		}
	}
	select {}
}

// offsetListenPort сдвигает порт в адресе вида ":50051" или "host:50051"
// на delta. Пустой адрес и адреса без порта возвращаются как есть.
func offsetListenPort(addr string, delta int) string {
	if addr == "" || delta == 0 {
		return addr
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return addr
	}
	return net.JoinHostPort(host, strconv.Itoa(port+delta))
}

func runClientMode(cfg *internal.Config, message string, chat bool, wait time.Duration) {
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		fatalErr("connect: %v\n\nПодсказка: проверьте, что внешний seed 2.26.197.80:50051 доступен.\nЕсли вы в корпоративной сети/VPN — попробуйте отключить другие VPN (VanyaVPN, Outline).", err)
	}
	// ExitCountry может быть пустым — тогда узел выхода выбирается случайно.
	if _, err := cli.SelectExit(cfg.ExitCountry); err != nil {
		fatalErr("exit select: %v\n\nВ реестре нет exit-узлов. Проверьте, что на сервере запущены все 3 роли (entry/mid/exit).", err)
	}
	if message != "" {
		// UDP не обнаруживает потерю (мёртвый exit молча съедает пакеты),
		// поэтому при отсутствии ответа делается одна повторная попытка
		// на новой сессии.
		const attempts = 2
		for i := 1; i <= attempts; i++ {
			before := cli.ResponseCount()
			if err := cli.SendData([]byte(message)); err != nil {
				fatalErr("send: %v", err)
			}
			time.Sleep(wait)
			if cli.ResponseCount() > before {
				return
			}
			if i < attempts {
				log.Printf("no response after %s, retrying on a fresh session (%d/%d)", wait, i, attempts)
				cli.DropSession()
			}
		}
		log.Printf("message sent, but no response received within %s", wait)
		return
	}
	cli.Run()
}

// runTunnelEcho — тест M1: открывает эхо-стрим через TRN (exit эхоит данные
// через net.Pipe, внешняя сеть не нужна), отправляет сообщение и проверяет,
// что эхо совпало. Валидирует ядро стримов: открытие, двунаправленные
// данные, закрытие — поверх одного TRN-маршрута.
func runTunnelEcho(cfg *internal.Config) {
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		fatalErr("[TunnelEcho] connect: %v\n\nПроверьте доступность seed 2.26.197.80:50051.", err)
	}
	s, err := cli.OpenStream("echo", 0)
	if err != nil {
		fatalErr("[TunnelEcho] open stream: %v", err)
	}
	defer s.Close()

	const msg = "hello-trn-stream-12345"
	log.Printf("[TunnelEcho] stream opened, sending %q", msg)
	if err := s.Write([]byte(msg)); err != nil {
		fatalErr("[TunnelEcho] write: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := s.Read(buf)
	if err != nil {
		fatalErr("[TunnelEcho] read echo: %v", err)
	}
	echo := string(buf[:n])
	log.Printf("[TunnelEcho] got echo: %q", echo)
	if echo == msg {
		log.Printf("[TunnelEcho] SUCCESS: echo matches (%d bytes round-trip)", n)
	} else {
		log.Printf("[TunnelEcho] MISMATCH: sent %q got %q", msg, echo)
		os.Exit(1)
	}
}

// runTunnelHTTP — тест M2: открывает стрим к real-цели host:port, exit
// диалит её и проксирует байты; клиент отправляет HTTP GET и читает ответ.
// Валидирует настоящий прокси-шлюз на exit-узле (dial + bidirectional proxy).
func runTunnelHTTP(cfg *internal.Config, target string) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		fatalErr("[TunnelHTTP] bad target %q (expect host:port): %v", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		fatalErr("[TunnelHTTP] bad port: %v", err)
	}
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		fatalErr("[TunnelHTTP] connect: %v\n\nПроверьте доступность seed 2.26.197.80:50051.", err)
	}
	s, err := cli.OpenStream(host, port)
	if err != nil {
		fatalErr("[TunnelHTTP] open stream to %s: %v", target, err)
	}
	defer s.Close()

	req := "GET / HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: trn-tunnel-test\r\nAccept: */*\r\n\r\n"
	log.Printf("[TunnelHTTP] stream to %s opened, sending HTTP GET", target)
	if err := s.Write([]byte(req)); err != nil {
		fatalErr("[TunnelHTTP] write: %v", err)
	}
	var resp []byte
	buf := make([]byte, 4096)
	for {
		n, rerr := s.Read(buf)
		if n > 0 {
			resp = append(resp, buf[:n]...)
		}
		if rerr != nil {
			break // EOF: exit закрыл стрим (цель завершила ответ)
		}
	}
	log.Printf("[TunnelHTTP] received %d bytes from %s", len(resp), target)
	if len(resp) == 0 {
		log.Printf("[TunnelHTTP] FAIL: empty response")
		os.Exit(1)
	}
	// печатаем первый сегмент (заголовок статуса + начало тела)
	preview := string(resp)
	if len(preview) > 600 {
		preview = preview[:600] + "..."
	}
	log.Printf("[TunnelHTTP] response preview:\n%s", preview)
	if strings.Contains(string(resp), "HTTP/1") {
		log.Printf("[TunnelHTTP] SUCCESS: received valid HTTP response through TRN tunnel")
	} else {
		log.Printf("[TunnelHTTP] WARNING: response does not look like HTTP")
	}
}

// runMobileSelftest — самопроверка gomobile-API (пакет mobile) на живой
// сети: connect → status → sendTest (TRN-ACK) → disconnect. Доказывает, что
// логика, которую будет вызывать Android-приложение, работает (без самого
// gomobile bind — он требует NDK и проверяется на этапе M3b).
func runMobileSelftest() {
	log.Printf("[MobileSelftest] status before connect: %s", mobile.Status())

	// Проверка gomobile-API фильтрации (Android вызывает эти же методы):
	// настройки VPN и список подсетей страны (для excludeRoute).
	mobile.ConfigureVpn(true, true, "RU", "")
	if s := mobile.LocalCIDRs(); s == "" {
		fatalErr("[MobileSelftest] LocalCIDRs пуст: встроенный список подсетей не загрузился")
	} else {
		log.Printf("[MobileSelftest] LocalCIDRs: %d подсетей", strings.Count(s, "\n")+1)
	}

	if err := mobile.Connect("", ""); err != "" {
		fatalErr("[MobileSelftest] connect failed: %s\n\nПроверьте доступность seed 2.26.197.80:50051.", err)
	}
	log.Printf("[MobileSelftest] connect OK, status: %s", mobile.Status())
	if mobile.Status() != "connected" {
		fatalErr("[MobileSelftest] expected status 'connected', got %q", mobile.Status())
	}

	resp := mobile.SendTest("mobile-selftest-2026", 20)
	log.Printf("[MobileSelftest] sendTest response: %q", resp)
	if !strings.Contains(resp, "TRN-ACK") {
		fatalErr("[MobileSelftest] expected TRN-ACK in response, got %q", resp)
	}
	log.Printf("[MobileSelftest] sendTest SUCCESS")

	mobile.Disconnect()
	log.Printf("[MobileSelftest] disconnect, status: %s", mobile.Status())
	if mobile.Status() != "disconnected" {
		fatalErr("[MobileSelftest] expected status 'disconnected', got %q", mobile.Status())
	}
	log.Printf("[MobileSelftest] ALL SUCCESS: gomobile-API works end-to-end")
}

// runSocks5Proxy — постоянный SOCKS5→TRN прокси: трафик приложений/браузера,
// адрес которого укажет пользователь, идёт через сеть TRN. Блокируется.
func runSocks5Proxy(addr string) {
	cli := internal.NewTRNClient(&internal.Config{
		BootstrapPort: internal.DefaultBootstrapPort,
		SeedPort:      internal.DefaultSeedPort,
	})
	if err := cli.Connect(); err != nil {
		fatalErr("[Socks5] connect: %v\n\nПроверьте доступность seed 2.26.197.80:50051.", err)
	}
	if _, err := cli.SelectExit(""); err != nil {
		fatalErr("[Socks5] exit select: %v\n\nВ реестре нет exit-узлов.", err)
	}
	bridge, err := internal.NewSocks5Bridge(cli, addr)
	if err != nil {
		fatalErr("[Socks5] listen %s: %v", addr, err)
	}
	log.Printf("[Socks5] TRN SOCKS5-прокси на %s", bridge.Addr())
	log.Printf("[Socks5] Укажите этот SOCKS5-адрес в браузере/приложениях — трафик пойдёт через TRN. Ctrl+C для остановки.")
	bridge.Serve() // блокируется до остановки
}

// runSocks5Selftest — десктоп-проверка ядра пути B (tun2socks+SOCKS5):
// поднимает SOCKS5→TRN мост и делает Н ОДНОВРЕМЕННЫХ HTTP GET через него
// (имитация нагрузки браузера: много соединений параллельно). Путь:
// http.Client → SOCKS5 → мост → TRN-стрим → exit (dial example.com:80) →
// интернет → обратно. Проверяет мост и потокобезопасность стримов целиком.
func runSocks5Selftest() {
	cli := internal.NewTRNClient(&internal.Config{
		BootstrapPort: internal.DefaultBootstrapPort,
		SeedPort:      internal.DefaultSeedPort,
	})
	if err := cli.Connect(); err != nil {
		fatalErr("[Socks5Selftest] connect: %v\n\nПроверьте доступность seed 2.26.197.80:50051.", err)
	}
	if _, err := cli.SelectExit(""); err != nil {
		fatalErr("[Socks5Selftest] exit select: %v\n\nВ реестре нет exit-узлов.", err)
	}
	bridge, err := internal.NewSocks5Bridge(cli, "127.0.0.1:0")
	if err != nil {
		fatalErr("[Socks5Selftest] bridge listen: %v", err)
	}
	go bridge.Serve()
	defer bridge.Close()
	log.Printf("[Socks5Selftest] SOCKS5→TRN bridge on %s", bridge.Addr())

	dialer, err := proxy.SOCKS5("tcp", bridge.Addr(), nil, nil)
	if err != nil {
		fatalErr("[Socks5Selftest] socks dialer: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{Dial: dialer.Dial},
		Timeout:   30 * time.Second,
	}

	const n = 8 // одновременных запросов (как вкладки/ресурсы браузера)
	const target = "http://example.com/"
	log.Printf("[Socks5Selftest] %d concurrent GET %s via SOCKS5→TRN→exit", n, target)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, fail := 0, 0
	for i := 1; i <= n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := client.Get(target)
			if err != nil {
				mu.Lock()
				fail++
				mu.Unlock()
				log.Printf("[Socks5Selftest] req %d: error %v", i, err)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			resp.Body.Close()
			mu.Lock()
			if resp.StatusCode == 200 && len(body) > 0 {
				ok++
			} else {
				fail++
			}
			mu.Unlock()
			log.Printf("[Socks5Selftest] req %d: %s (%d bytes)", i, resp.Status, len(body))
		}(i)
	}
	wg.Wait()
	log.Printf("[Socks5Selftest] results: %d ok, %d fail (of %d concurrent)", ok, fail, n)
	if ok == n {
		log.Printf("[Socks5Selftest] SUCCESS: %d concurrent requests through SOCKS5→TRN→exit→internet", n)
	} else {
		log.Printf("[Socks5Selftest] FAIL: %d/%d failed", fail, n)
		os.Exit(1)
	}
}
