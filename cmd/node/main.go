// trn — единый бинарник сети TRN.
//
//	trn.exe                        режим узла: сервер + клиент сети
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
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"trn/internal"
	"trn/mobile"
)

func main() {
	configPath := flag.String("config", "", "путь к конфигу (по умолчанию configs/node.yaml, если есть, иначе значения по умолчанию)")
	message := flag.String("message", "", "клиентский режим: отправить одно сообщение и дождаться ответа")
	chat := flag.Bool("chat", false, "клиентский режим: интерактивный ввод сообщений")
	wait := flag.Duration("wait", 10*time.Second, "время ожидания ответа в режиме --message")
	tunnelEcho := flag.Bool("tunnel-echo", false, "тест туннеля M1: эхо-стрим через TRN (без внешней сети)")
	tunnelHTTP := flag.String("tunnel-http", "", "тест туннеля M2: HTTP GET через туннель TRN, формат host:port")
	mobileSelftest := flag.Bool("mobile-selftest", false, "самопроверка gomobile-API (пакет mobile): connect/sendTest/status/disconnect")
	flag.Parse()

	cfg := loadConfig(*configPath)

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
	runNodeMode(cfg)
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
		log.Fatalf("config load: %v", err)
	}
	return cfg
}

func runNodeMode(cfg *internal.Config) {
	node := internal.NewUniversalNode(cfg)
	if err := node.Start(); err != nil {
		log.Fatalf("node start: %v", err)
	}
	select {}
}

func runClientMode(cfg *internal.Config, message string, chat bool, wait time.Duration) {
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		log.Fatalf("connect: %v", err)
	}
	// ExitCountry может быть пустым — тогда узел выхода выбирается случайно.
	if _, err := cli.SelectExit(cfg.ExitCountry); err != nil {
		log.Fatalf("exit select: %v", err)
	}
	if message != "" {
		// UDP не обнаруживает потерю (мёртвый exit молча съедает пакеты),
		// поэтому при отсутствии ответа делается одна повторная попытка
		// на новой сессии.
		const attempts = 2
		for i := 1; i <= attempts; i++ {
			before := cli.ResponseCount()
			if err := cli.SendData([]byte(message)); err != nil {
				log.Fatalf("send: %v", err)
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
		log.Fatalf("[TunnelEcho] connect: %v", err)
	}
	s, err := cli.OpenStream("echo", 0)
	if err != nil {
		log.Fatalf("[TunnelEcho] open stream: %v", err)
	}
	defer s.Close()

	const msg = "hello-trn-stream-12345"
	log.Printf("[TunnelEcho] stream opened, sending %q", msg)
	if err := s.Write([]byte(msg)); err != nil {
		log.Fatalf("[TunnelEcho] write: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := s.Read(buf)
	if err != nil {
		log.Fatalf("[TunnelEcho] read echo: %v", err)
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
		log.Fatalf("[TunnelHTTP] bad target %q (expect host:port): %v", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		log.Fatalf("[TunnelHTTP] bad port: %v", err)
	}
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		log.Fatalf("[TunnelHTTP] connect: %v", err)
	}
	s, err := cli.OpenStream(host, port)
	if err != nil {
		log.Fatalf("[TunnelHTTP] open stream to %s: %v", target, err)
	}
	defer s.Close()

	req := "GET / HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: trn-tunnel-test\r\nAccept: */*\r\n\r\n"
	log.Printf("[TunnelHTTP] stream to %s opened, sending HTTP GET", target)
	if err := s.Write([]byte(req)); err != nil {
		log.Fatalf("[TunnelHTTP] write: %v", err)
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

	if err := mobile.Connect("", ""); err != "" {
		log.Fatalf("[MobileSelftest] connect failed: %s", err)
	}
	log.Printf("[MobileSelftest] connect OK, status: %s", mobile.Status())
	if mobile.Status() != "connected" {
		log.Fatalf("[MobileSelftest] expected status 'connected', got %q", mobile.Status())
	}

	resp := mobile.SendTest("mobile-selftest-2026", 20)
	log.Printf("[MobileSelftest] sendTest response: %q", resp)
	if !strings.Contains(resp, "TRN-ACK") {
		log.Fatalf("[MobileSelftest] expected TRN-ACK in response, got %q", resp)
	}
	log.Printf("[MobileSelftest] sendTest SUCCESS")

	mobile.Disconnect()
	log.Printf("[MobileSelftest] disconnect, status: %s", mobile.Status())
	if mobile.Status() != "disconnected" {
		log.Fatalf("[MobileSelftest] expected status 'disconnected', got %q", mobile.Status())
	}
	log.Printf("[MobileSelftest] ALL SUCCESS: gomobile-API works end-to-end")
}
