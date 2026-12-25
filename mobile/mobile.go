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
//	String err = Mobile.connect("", ""); // seed из встроенного в бинарник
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
	"strings"
	"sync"
	"time"

	"trn/internal"
	"trn/internal/tunnel"
	"trn/netfilter"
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
	vpnFile *os.File
	vpnStop chan struct{}
	vpnOn   bool

	// Настройки VPN (ConfigureVpn): фильтр рекламы/DNS и страна для обхода.
	vpnFilter   *netfilter.Filter
	vpnCountry  string
	vpnCacheDir string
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
// используется встроенный в бинарник seed-адрес (defaultSeedDomains).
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
		SeedDomain:    seedDomain,
		ExitCountry:   exitCountry,
		BootstrapPort: internal.DefaultBootstrapPort, // 50051 (иначе клиент зовёт 127.0.0.1:0)
		SeedPort:      internal.DefaultSeedPort,      // 50051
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
	return ""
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

// ---------- VPN: TUN <-> TRN (IP-in-TRN) ----------

// ConfigureVpn задаёт настройки VPN перед StartVpn:
//   - adBlock — блокировать рекламу и трекеры (DNS-фильтр, локальный NXDOMAIN);
//   - bypassLocal — местные сайты страны country идут мимо VPN (реальный IP;
//     на Android Java исключает подсети через VpnService.Builder.excludeRoute);
//   - cacheDir — каталог кэша списков (filesDir приложения), пусто — без кэша.
//
// Список рекламы загружается сразу (кэш или встроенный запасной), обновление
// из сети идёт в фоне. Вызывать до StartVpn (из фонового потока).
func ConfigureVpn(adBlock bool, bypassLocal bool, country string, cacheDir string) {
	country = netfilter.NormalizeCountry(country)
	flt := netfilter.NewFilter(netfilter.Options{CacheDir: cacheDir, AdBlock: adBlock})
	flt.StartRefresh()
	if bypassLocal {
		netfilter.RefreshLocalPrefixesAsync(country, cacheDir)
	}
	state.mu.Lock()
	state.vpnFilter = flt
	state.vpnCountry = country
	state.vpnCacheDir = cacheDir
	state.mu.Unlock()
	log.Printf("[Mobile] VPN-настройки: реклама=%v, местные сайты напрямую=%v (%s), доменов в фильтре: %d",
		adBlock, bypassLocal, country, flt.DomainCount())
}

// LocalCIDRs возвращает IPv4-подсети страны проживания одной строкой с
// записями через перевод строки ("a.b.c.d/nn\n...") — gomobile-биндинги Java
// не поддерживают []string (только []byte), поэтому Java-сторона разбивает
// строку сама (VpnService.Builder.excludeRoute, API 33+). Пустая строка —
// встроенных/кэшированных данных для страны нет.
func LocalCIDRs() string {
	state.mu.Lock()
	country, cacheDir := state.vpnCountry, state.vpnCacheDir
	state.mu.Unlock()
	if country == "" {
		country = netfilter.DefaultCountry
	}
	prefixes := netfilter.LocalPrefixes(country, cacheDir)
	if len(prefixes) == 0 {
		return ""
	}
	// Агрегация: плотные /16-блоки сворачиваются в один /16 — на Android число
	// вызовов Builder.excludeRoute и размер binder-транзакции establish() падают
	// в разы (MIUI переносит маршруты секундами). Покрытие входа сохраняется:
	// каждый исходный адрес входит в выходной префикс.
	before := len(prefixes)
	prefixes = netfilter.AggregateForExclude(prefixes, netfilter.DefaultExcludeDensity)
	log.Printf("[Mobile] местные подсети (%s): агрегировано %d -> %d префиксов для исключений",
		country, before, len(prefixes))
	parts := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		parts = append(parts, p.String())
	}
	return strings.Join(parts, "\n")
}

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
	flt := state.vpnFilter
	if flt == nil {
		// StartVpn без ConfigureVpn: блокировка рекламы по встроенному списку.
		flt = netfilter.NewFilter(netfilter.Options{AdBlock: true})
		flt.StartRefresh()
	}
	go vpnPumpOut(cli, f, stop, mtu, flt)
	go vpnPumpIn(cli, f, stop, flt)
	go vpnKeepAlive(cli, stop)
	log.Printf("[Mobile] VPN запущен: TUN fd=%d, MTU=%d, IP=%s, реклама=%v (доменов: %d)",
		fd, mtu, tunnel.DefaultClientIP, flt.AdBlockEnabled(), flt.DomainCount())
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
	flt := state.vpnFilter
	state.vpnOn = false
	state.vpnFile = nil
	state.vpnStop = nil
	state.mu.Unlock()

	close(stop)
	if f != nil {
		_ = f.Close()
	}
	log.Printf("[Mobile] VPN остановлен")
	if flt != nil && flt.AdBlockEnabled() {
		log.Printf("[AdBlock] заблокировано рекламных запросов за сессию (DNS/DoH): %d", flt.BlockedCount())
	}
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
// DNS-запросы предварительно обрабатывает netfilter (блокировка рекламы и
// NAT виртуального DNS); локальный ответ NXDOMAIN сразу пишется обратно в TUN.
func vpnPumpOut(cli *internal.TRNClient, f *os.File, stop chan struct{}, mtu int, flt *netfilter.Filter) {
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
		out, reply := flt.ProcessOutbound(pkt)
		if len(reply) > 0 {
			if _, werr := f.Write(reply); werr != nil && !vpnStopped(stop) {
				log.Printf("[Mobile] VPN запись DNS-ответа в TUN: %v", werr)
			}
		}
		if len(out) == 0 {
			continue
		}
		if first {
			first = false
			log.Printf("[Mobile] VPN: первый IP-пакет из TUN (%d байт) -> TRN", len(out))
		}
		if err := cli.SendTunnelPacket(out); err != nil {
			log.Printf("[Mobile] VPN отправка пакета в TRN: %v", err)
		}
	}
}

// vpnPumpIn читает IP-пакеты из TRN (ответы exit-шлюза) и пишет их в TUN.
// Ответы DNS от UpstreamDNS netfilter подменяет на адрес VirtualDNS.
func vpnPumpIn(cli *internal.TRNClient, f *os.File, stop chan struct{}, flt *netfilter.Filter) {
	first := true
	for {
		select {
		case <-stop:
			return
		case pkt := <-cli.TunnelPackets():
			pkt = flt.ProcessInbound(pkt)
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
// ждал handshake) и раз в 20 минут шлёт служебный ICMP-пакет к exit-шлюзу:
// узлы продлевают TTL сессии при получении туннельного пакета, поэтому
// сессия не протухает, пока VPN включён (скользящий TTL, как на Windows).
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
	ticker := time.NewTicker(20 * time.Minute)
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
