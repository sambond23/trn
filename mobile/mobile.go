// Package mobile — поверхность TRN для мобильных клиентов (Android/iOS),
// собираемая через `gomobile bind`. Сигнатуры намеренно просты (string/int/
// error и экспортируемые интерфейсы): gomobile не умеет биндить каналы,
// net.Conn или goroutines, поэтому вся сложность (TRNClient, стримы,
// netstack) спрятана внутри пакета, а наружу отдаются базовые типы.
//
// Типичный способ использования на Android (Java):
//
//	// VpnService: TUN-дескриптор передаётся в Go и живёт там
//	int fd = pfd.detachFd();            // ParcelFileDescriptor от Builder.establish()
//	String err = Mobile.connect("seed.example.net", ""); // seed из TRN_SEED_DOMAIN или аргумента
//	err = Mobile.startVpn(fd, 1280);    // насосы TUN <-> TRN (IP-in-TRN)
//	...
//	Mobile.stopVpn();                   // закрывает TUN fd
//	Mobile.disconnect();
//
// Пакет не использует cgo и не импортирует ничего Android-специфичного,
// поэтому полностью проверяем на десктопе (см. --mobile-selftest).
package mobile

import (
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"trn/internal"
	"trn/internal/tunnel"
)

// State — общее состояние мобильной сессии (один клиент на процесс).
type State struct {
	mu            sync.Mutex
	cli           *internal.TRNClient
	conn          bool
	connecting    bool
	connGen       uint64 // поколение подключения: Disconnect отменяет незавершённый Connect
	nodeRunning   bool   // узел TRN запущен (3 ноды: entry/mid/exit)
	nodeStarting  bool
	nodeInstances []*internal.UniversalNode

	// VPN-насосы (TUN <-> TRN).
	vpnFile     *os.File
	vpnStop     chan struct{}
	vpnOn       bool
	exitCountry string // текущая страна exit (для fallback при сбое переключения)
}

var state = &State{}

// intPtr возвращает указатель на int (для BridgePort *int в Config).
func intPtr(v int) *int { return &v }

// StartNode запускает узел TRN: 3 ноды (entry/mid/exit) в одном процессе,
// как десктопный trn.exe без флагов. Узлы работают в фоне пока жив процесс
// приложения. Возвращает "" при успехе или текст ошибки (для показа в UI).
func StartNode() string {
	state.mu.Lock()
	if state.nodeRunning {
		state.mu.Unlock()
		return "узел уже запущен"
	}
	if state.nodeStarting {
		state.mu.Unlock()
		return "узел уже запускается"
	}
	state.nodeStarting = true
	state.mu.Unlock()

	cfg := &internal.Config{
		Transport:     "udp",
		BootstrapPort: internal.DefaultBootstrapPort,
		SeedPort:      internal.DefaultSeedPort,
		BridgePort:    intPtr(0), // мост выключен на мобильном
	}
	var started []*internal.UniversalNode
	var startErr string
	for i := 0; i < 3; i++ {
		nodeCfg := *cfg // каждой ноде — своя копия конфига
		nodeCfg.NodeID = 0
		n := internal.NewUniversalNode(&nodeCfg)
		if err := n.Start(); err != nil {
			startErr = "запуск ноды " + fmt.Sprint(i+1) + ": " + err.Error()
			break
		}
		started = append(started, n)
	}

	state.mu.Lock()
	state.nodeStarting = false
	if startErr != "" {
		state.mu.Unlock()
		for _, n := range started {
			_ = n.Stop()
		}
		return startErr
	}
	state.nodeInstances = append(state.nodeInstances, started...)
	state.nodeRunning = true
	state.mu.Unlock()
	log.Printf("[Mobile] TRN узел запущен: 3 ноды (entry/mid/exit) в одном процессе")
	return ""
}

// StopNode останавливает запущенный узел TRN (все 3 ноды).
func StopNode() string {
	state.mu.Lock()
	if !state.nodeRunning {
		state.mu.Unlock()
		return "узел не запущен"
	}
	nodes := state.nodeInstances
	state.nodeInstances = nil
	state.nodeRunning = false
	state.mu.Unlock()

	for _, n := range nodes {
		if err := n.Stop(); err != nil {
			log.Printf("[Mobile] ошибка остановки узла: %v", err)
		}
	}
	log.Printf("[Mobile] TRN узел остановлен (%d нод)", len(nodes))
	return ""
}

// NodeRunning сообщает, запущен ли узел TRN в этом процессе (для UI настроек).
func NodeRunning() bool {
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.nodeRunning
}

// Connect подключается к сети TRN. seedDomain может быть пустым — тогда
// используется TRN_SEED_DOMAIN из окружения (домен или "host:port");
// вкомпилированных адресов в публичных сборках нет.
// exitCountry — желаемая страна exit-узла (пусто = любая).
// Возвращает "" при успехе или текст ошибки (для показа в UI).
// Блокирует вызывающий поток — вызывать из фонового потока Android.
func Connect(seedDomain string, exitCountry string) string {
	state.mu.Lock()
	if state.conn {
		state.mu.Unlock()
		return "already connected"
	}
	if state.connecting {
		state.mu.Unlock()
		return "connecting already in progress"
	}
	state.connecting = true
	state.connGen++
	gen := state.connGen
	state.mu.Unlock()

	cfg := &internal.Config{
		SeedDomain:      seedDomain,
		ExitCountry:     exitCountry,
		BootstrapPort:   internal.DefaultBootstrapPort, // 50051 (иначе клиент зовёт 127.0.0.1:0)
		SeedPort:        internal.DefaultSeedPort,      // 50051
		RegistryRefresh: 15 * time.Second, // фоновый refresh реестра: иначе LastSeen протухает и список стран пустеет
	}
	cli := internal.NewTRNClient(cfg)
	var errText string
	if err := cli.Connect(); err != nil {
		errText = "connect: " + err.Error()
	} else if _, err := cli.SelectExit(exitCountry); err != nil {
		errText = "exit select: " + err.Error()
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	if state.connGen != gen {
		// Пока подключались, пользователь отменил (Disconnect) или начал новое подключение.
		return "connect cancelled"
	}
	state.connecting = false
	if errText != "" {
		return errText
	}
	state.cli = cli
	state.conn = true
	state.exitCountry = exitCountry // запоминаем текущую страну (для fallback при переключении)
	return ""
}

// GetExitCountries возвращает список стран, где есть активные exit-узлы.
// Список строится из реестра сети (после подключения к seed).
// Возвращает страны, разделённые запятой (например: "RU,NL,DE"),
// или пустую строку, если клиент не подключён или в сети нет exit-узлов.
// (gomobile не поддерживает []string, поэтому возвращаем строку.)
func GetExitCountries() string {
	state.mu.Lock()
	cli := state.cli
	connected := state.conn
	state.mu.Unlock()

	if !connected || cli == nil {
		return ""
	}

	// Получаем все узлы из реестра и фильтруем exit-узлы по стране.
	nodes := cli.Registry().GetNodes("exit", "")
	countrySet := make(map[string]bool)
	for _, n := range nodes {
		if n.Country != "" {
			countrySet[n.Country] = true
		}
	}

	countries := make([]string, 0, len(countrySet))
	for c := range countrySet {
		countries = append(countries, c)
	}
	// Сортируем для стабильности.
	sort.Strings(countries)
	return strings.Join(countries, ",")
}

// SendTest отправляет сообщение через сеть TRN и ждёт ответ до timeoutSec
// секунд. Возвращает текст ответа (например "TRN-ACK: ...") или описание
// ошибки/таймаута. Блокирует вызывающий поток — вызывать из фонового
// потока Android.
func SendTest(message string, timeoutSec int) string {
	state.mu.Lock()
	cli := state.cli
	connected := state.conn
	state.mu.Unlock()
	if !connected || cli == nil {
		return "not connected"
	}
	respCh := make(chan string, 1)
	cli.SetResponseCallback(func(payload []byte) {
		select {
		case respCh <- string(payload):
		default: // уже есть ответ — не блокируем recvLoop
		}
	})
	if err := cli.SendData([]byte(message)); err != nil {
		return "send: " + err.Error()
	}
	if timeoutSec <= 0 {
		timeoutSec = 15
	}
	select {
	case resp := <-respCh:
		return resp
	case <-time.After(time.Duration(timeoutSec) * time.Second):
		return "timeout: no response within " + fmt.Sprint(timeoutSec) + "s"
	}
}

// Status возвращает строку состояния для UI: "disconnected", "connecting"
// или "connected". Не блокируется на время подключения.
func Status() string {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.conn && state.cli != nil {
		return "connected"
	}
	if state.connecting {
		return "connecting"
	}
	return "disconnected"
}

// Disconnect сбрасывает сессию и останавливает VPN-насосы (TUN закрывается).
// UDP-сокет клиент закрывается вместе с процессом; для мобильного
// приложения (один клиент на процесс) этого достаточно.
func Disconnect() {
	StopVpn()
	state.mu.Lock()
	defer state.mu.Unlock()
	state.connGen++ // отменяет незавершённый Connect
	state.connecting = false
	state.cli = nil
	state.conn = false
}

// SwitchExitCountry меняет страну exit-узла «на горячую»: пересоздаёт
// TRN-сессию с новой страной и перезапускает VPN-насосы (TUN не закрывается,
// Android VPN-интерфейс остаётся поднятым — трафик не прерывается надолго).
// exitCountry — новая страна (пусто = любая). Возвращает "" при успехе или
// текст ошибки. Блокирует вызывающий поток — вызывать из фонового потока.
func SwitchExitCountry(exitCountry string) string {
	state.mu.Lock()
	hadVpn := state.vpnOn
	vpnFile := state.vpnFile
	vpnStop := state.vpnStop
	oldCountry := state.exitCountry
	wasConnected := state.conn && state.cli != nil
	state.mu.Unlock()

	log.Printf("[Mobile] SwitchExitCountry(%q): hadVpn=%v wasConnected=%v oldCountry=%q",
		exitCountry, hadVpn, wasConnected, oldCountry)

	if !wasConnected {
		return "not connected"
	}

	// 1. Останавливаем старые VPN-насосы (TUN остаётся открыт — fd не трогаем,
	// только горутины перекачки; Android VPN-интерфейс не падает).
	if hadVpn {
		close(vpnStop)
	}

	// 2. Сбрасываем сессию (Disconnect без StopVpn: TUN не закрываем).
	state.mu.Lock()
	state.connGen++
	state.connecting = false
	state.cli = nil
	state.conn = false
	state.vpnOn = false
	state.mu.Unlock()

	seedDomain := ""
	if e := os.Getenv("TRN_SEED_DOMAIN"); e != "" {
		seedDomain = e
	}

	// 3. Новое подключение с новой страной exit.
	log.Printf("[Mobile] SwitchExitCountry: reconnecting with exitCountry=%q", exitCountry)
	errText := Connect(seedDomain, exitCountry)

	// Fallback: если новая страна не сработала (нет exit-узлов, таймаут и т.п.) —
	// переподключаемся со СТАРОЙ страной, чтобы пользователь не остался без интернета.
	if errText != "" && oldCountry != "" && oldCountry != exitCountry {
		log.Printf("[Mobile] SwitchExitCountry: %q failed (%s), falling back to %q",
			exitCountry, errText, oldCountry)
		errText = Connect(seedDomain, oldCountry)
		if errText == "" {
			exitCountry = oldCountry // фиксируем откат
		}
	}

	if errText != "" {
		log.Printf("[Mobile] SwitchExitCountry: reconnect FAILED: %s", errText)
		return "reconnect: " + errText
	}
	log.Printf("[Mobile] SwitchExitCountry: reconnect OK (country=%q)", exitCountry)

	// 4. Перезапуск VPN-насосов на новом клиенте.
	if hadVpn && vpnFile != nil {
		state.mu.Lock()
		newCli := state.cli
		state.mu.Unlock()
		if newCli == nil {
			return "reconnect: client lost"
		}
		//vpnFile — тот же TUN fd: Go-ядро снова пишет в него.
		errText = startVpnPumps(newCli, vpnFile, tunnel.DefaultMTU)
		if errText != "" {
			return "vpn restart: " + errText
		}
	}
	log.Printf("[Mobile] exit switched to country %q", exitCountry)
	return ""
}

// startVpnPumps — общая часть StartVpn: горутны перекачки TUN <-> TRN.
// Вызывается из StartVpn и SwitchExitCountry (TUN fd уже detachment'нут).
func startVpnPumps(cli *internal.TRNClient, f *os.File, mtu int) string {
	if cli == nil || f == nil {
		return "not connected"
	}
	stop := make(chan struct{})
	state.mu.Lock()
	state.vpnFile = f
	state.vpnStop = stop
	state.vpnOn = true
	state.mu.Unlock()

	go vpnPumpOut(cli, f, stop, mtu)
	go vpnPumpIn(cli, f, stop)
	go vpnKeepAlive(cli, stop)
	return ""
}

// ---------- VPN: TUN <-> TRN (IP-in-TRN) ----------

// StartVpn запускает перекачку IP-пакетов между TUN-интерфейсом Android и
// сетью TRN (как Wintun-режим на десктопе):
//
//	TUN (приложения) -> SendTunnelPacket -> TRN -> exit-шлюз -> интернет
//	интернет -> exit-шлюз -> TunnelPackets -> TUN (приложения)
//
// fd — файловый дескриптор TUN (ParcelFileDescriptor.detachFd()): после
// вызова дескриптором владеет Go и закрывает его в StopVpn (закрытие TUN
// снимает VPN-интерфейс Android). mtu — MTU TUN-интерфейса (обычно 1280,
// см. tunnel.DefaultMTU). Требует предварительного Connect().
// Возвращает "" при успехе или текст ошибки.
func StartVpn(fd int, mtu int) string {
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.conn || state.cli == nil {
		closeFd(fd)
		return "not connected"
	}
	if state.vpnOn {
		closeFd(fd)
		return "vpn already running"
	}
	if fd < 0 {
		return "bad tun fd"
	}
	if mtu <= 0 {
		mtu = tunnel.DefaultMTU
	}
	// Неблокирующий режим: os.File регистрируется в runtime poller, и
	// Close() надёжно будит читающий поток.
	_ = setNonblock(fd)
	f := os.NewFile(uintptr(fd), "tun")
	if f == nil {
		return "bad tun fd"
	}
	stop := make(chan struct{})
	state.vpnFile = f
	state.vpnStop = stop
	state.vpnOn = true
	cli := state.cli
	go vpnPumpOut(cli, f, stop, mtu)
	go vpnPumpIn(cli, f, stop)
	go vpnKeepAlive(cli, stop)
	log.Printf("[Mobile] VPN запущен: TUN fd=%d, MTU=%d, IP=%s", fd, mtu, tunnel.DefaultClientIP)
	return ""
}

// StopVpn останавливает VPN-насосы и закрывает TUN-дескриптор (VPN-интерфейс
// Android при этом исчезает). Идемпотентна; сессию TRN (Connect) не рвёт.
func StopVpn() {
	state.mu.Lock()
	if !state.vpnOn {
		state.mu.Unlock()
		return
	}
	f := state.vpnFile
	stop := state.vpnStop
	state.vpnOn = false
	state.vpnFile = nil
	state.vpnStop = nil
	state.mu.Unlock()

	close(stop)
	if f != nil {
		_ = f.Close()
	}
	log.Printf("[Mobile] VPN остановлен")
}

// VpnActive сообщает, запущен ли VPN-насос (TUN подключён к сети TRN).
func VpnActive() bool {
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.vpnOn
}

// closeFd закрывает переданный, но не принятый дескриптор TUN (чтобы не течь).
func closeFd(fd int) {
	if fd < 0 {
		return
	}
	if f := os.NewFile(uintptr(fd), "tun"); f != nil {
		_ = f.Close()
	}
}

func vpnStopped(stop chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// vpnPumpOut читает IP-пакеты из TUN (от приложений) и шлёт их через TRN.
func vpnPumpOut(cli *internal.TRNClient, f *os.File, stop chan struct{}, mtu int) {
	bufSize := mtu + 128
	if bufSize < 2048 {
		bufSize = 2048
	}
	buf := make([]byte, bufSize)
	first := true
	for {
		n, err := f.Read(buf)
		if err != nil {
			if !vpnStopped(stop) {
				log.Printf("[Mobile] VPN чтение TUN: %v", err)
				go StopVpn()
			}
			return
		}
		// Туннелируем только IPv4; IPv6-пакеты (уведённые в TUN для защиты
		// от утечек) и мусор дропаются.
		if n < 20 || buf[0]>>4 != 4 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if first {
			first = false
			log.Printf("[Mobile] VPN: первый IP-пакет из TUN (%d байт) -> TRN", len(pkt))
		}
		if err := cli.SendTunnelPacket(pkt); err != nil {
			log.Printf("[Mobile] VPN отправка пакета в TRN: %v", err)
		}
	}
}

// vpnPumpIn читает IP-пакеты из TRN (ответы exit-шлюза) и пишет их в TUN.
func vpnPumpIn(cli *internal.TRNClient, f *os.File, stop chan struct{}) {
	first := true
	for {
		select {
		case <-stop:
			return
		case pkt := <-cli.TunnelPackets():
			if len(pkt) < 20 || pkt[0]>>4 != 4 {
				continue
			}
			if _, err := f.Write(pkt); err != nil {
				if !vpnStopped(stop) {
					log.Printf("[Mobile] VPN запись в TUN: %v", err)
					go StopVpn()
				}
				return
			}
			if first {
				first = false
				log.Printf("[Mobile] VPN: первый IP-пакет из TRN (%d байт) -> TUN", len(pkt))
			}
		}
	}
}

// vpnKeepAlive сразу прогревает сессию (чтобы первый пакет приложения не
// ждал handshake) и раз в 20 секунд шлёт служебный ICMP-пакет к exit-шлюзу:
// держит NAT-маппинг клиента живым (CGNAT сбрасывает его за 30–120 с)
// и продлевает TTL сессии на узлах (скользящий TTL, как на Windows).
func vpnKeepAlive(cli *internal.TRNClient, stop chan struct{}) {
	gwIP, _, err := net.ParseCIDR(tunnel.DefaultCIDR) // exit-шлюз 10.200.0.1
	if err != nil {
		log.Printf("[Mobile] VPN keepalive: плохой CIDR шлюза %q: %v", tunnel.DefaultCIDR, err)
		return
	}
	gw := gwIP.To4()
	src := net.ParseIP(tunnel.DefaultClientIP).To4()
	if gw == nil || src == nil {
		return
	}
	var seq uint16
	send := func() {
		seq++
		inner := tunnel.BuildICMPEcho(src, gw, 0x7a02, seq, []byte("trn-mobile-keepalive"))
		if err := cli.SendTunnelPacket(inner); err != nil {
			log.Printf("[Mobile] VPN keepalive: ошибка отправки: %v", err)
		}
	}
	send() // прогрев сессии
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			send()
		}
	}
}
