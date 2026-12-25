//go:build windows && amd64

// Package vpn — десктопный VPN-режим TRN: Wintun TUN + IP-in-TRN туннель.
//
// Всё, что ОС делает с обычным сетевым интерфейсом, попадает в Wintun:
//   - приложение (браузер, игра, консоль) шлёт IP-пакет;
//   - ОС маршрутизирует его в TUN-адаптер "TRN" (default route);
//   - мы читаем пакет из Wintun и отправляем через TRN (SendTunnelPacket);
//   - exit-шлюз выпускает его в интернет и возвращает ответ;
//   - ответ приходит из TRN, и мы пишем его обратно в Wintun.
//
// Никаких SOCKS5 и ручных настроек прокси: пользователь просто запускает
// trn --vpn от имени администратора.
package vpn

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"

	"trn/internal"
	"trn/internal/tunnel"
	"trn/netfilter"
)

//go:embed wintun_amd64.dll
var wintunDLL []byte

const (
	AdapterName = "TRN"                  // имя TUN-адаптера в Windows
	TunnelType  = "TRN"                  // тип туннеля Wintun
	ClientIP    = tunnel.DefaultClientIP // виртуальный IP клиента (подсеть шлюза 10.200.0.0/24)
	ClientMask  = "255.255.255.0"        //
	DefaultDNS  = netfilter.VirtualDNS   // виртуальный DNS (10.200.0.53): NAT на 1.1.1.1 + блокировка рекламы
	RingSize    = 0x800000               // 8 МиБ ring-буфер Wintun

	// keepAliveInterval — период служебного ICMP-пакета через туннель:
	// узлы продлевают TTL сессии (скользящий TTL), пока VPN включён,
	// даже при простое. Заведомо меньше SessionTTL (1 час).
	keepAliveInterval = 20 * time.Minute
)

// Options — настройки VPN-режима.
type Options struct {
	DNS string // DNS-сервер на TUN-интерфейсе (пусто = VirtualDNS 10.200.0.53)

	// AdBlock — блокировать рекламу и трекеры по DNS-запросам (NXDOMAIN локально).
	AdBlock bool
	// BypassLocal — трафик к подсетям страны проживания пускать мимо VPN
	// (напрямую через физический шлюз, с реального IP).
	BypassLocal bool
	// LocalCountry — код страны для BypassLocal (ISO 3166-1 alpha-2; пусто = RU).
	LocalCountry string
	// CacheDir — каталог кэша списков (реклама, подсети); пусто = кэш пользователя.
	CacheDir string
}

// Vpn — активная VPN-сессия (Wintun + маршруты + насосы пакетов).
type Vpn struct {
	cli  *internal.TRNClient
	opts Options

	adapter *wintun.Adapter
	session wintun.Session

	adapterOpened  bool
	sessionStarted bool
	tunIndex       int

	// Физический маршрут по умолчанию (выясняется до смены маршрутов).
	physIndex   int
	physGateway string
	physHasIPv6 bool

	defaultRouteAdded bool
	ipv6Sink          bool
	bypassIPs         []string
	localRoutes       []netip.Prefix

	filter *netfilter.Filter

	txFirst sync.Once
	rxFirst sync.Once
	sendMu  sync.Mutex // сериализует запись в TUN (pumpIn и ответы DNS-фильтра)
}

// Start поднимает VPN: Wintun-адаптер, маршруты, насосы пакетов. Блокируется
// до отмены ctx, после чего восстанавливает маршруты и удаляет адаптер.
func Start(ctx context.Context, cli *internal.TRNClient, opts Options) error {
	if opts.DNS == "" {
		opts.DNS = DefaultDNS
	}
	if opts.LocalCountry == "" {
		opts.LocalCountry = netfilter.DefaultCountry
	}
	if opts.CacheDir == "" {
		if d, err := os.UserCacheDir(); err == nil {
			opts.CacheDir = filepath.Join(d, "trn")
		}
	}
	v := &Vpn{cli: cli, opts: opts}
	v.filter = netfilter.NewFilter(netfilter.Options{CacheDir: opts.CacheDir, AdBlock: opts.AdBlock})
	v.filter.StartRefresh()
	log.Printf("[VPN] блокировка рекламы: %v (доменов в списке: %d), обход местных сайтов: %v (%s)",
		opts.AdBlock, v.filter.DomainCount(), opts.BypassLocal, netfilter.NormalizeCountry(opts.LocalCountry))
	if err := v.init(); err != nil {
		v.Cleanup()
		return err
	}
	// Закрытие окна консоли убивает процесс без сигнала (CTRL_CLOSE_EVENT):
	// маршруты остались бы указывать на мёртвый адаптер и интернет бы лёг.
	// Ловим событие и восстанавливаем сеть сами.
	setCloseHandler(v.Cleanup)
	go v.pumpOut(ctx)
	go v.pumpIn(ctx)
	go v.pumpKeepAlive(ctx)
	if err := v.addRoutes(); err != nil {
		v.Cleanup()
		return err
	}
	log.Printf("[VPN] ПОДКЛЮЧЕНО: весь IPv4-трафик системы идёт через TRN (TUN %s, IP %s, DNS %s)",
		AdapterName, ClientIP, opts.DNS)
	log.Printf("[VPN] мимо туннеля (напрямую): адреса узлов TRN %v", v.bypassIPs)
	<-ctx.Done()
	log.Printf("[VPN] отключение, восстанавливаю маршруты...")
	v.Cleanup()
	if v.filter != nil {
		log.Printf("[AdBlock] заблокировано DNS-запросов за сессию: %d", v.filter.BlockedCount())
	}
	return nil
}

// init проверяет права, готовит wintun.dll, создаёт адаптер и настраивает IP.
func (v *Vpn) init() error {
	if err := EnsureElevated(); err != nil {
		return err
	}
	if err := ensureWintunDLL(); err != nil {
		return err
	}
	log.Printf("[VPN] wintun.dll %s, драйвер 0x%x", wintun.Version(), runningDriverVersion())

	// Физический default route надо запомнить ДО добавления маршрутов в TUN.
	idx, gw, err := physicalDefaultRoute()
	if err != nil {
		return fmt.Errorf("не удалось определить физический маршрут по умолчанию: %w", err)
	}
	v.physIndex, v.physGateway = idx, gw
	v.physHasIPv6 = hasPhysicalIPv6()
	log.Printf("[VPN] физический шлюз: ifIndex=%d gateway=%s, IPv6-маршрут: %v", idx, gw, v.physHasIPv6)

	// Адаптер: создать новый или переиспользовать оставшийся от прошлого запуска.
	adapter, err := wintun.CreateAdapter(AdapterName, TunnelType, nil)
	if err != nil {
		if a2, err2 := wintun.OpenAdapter(AdapterName); err2 == nil {
			log.Printf("[VPN] переиспользую существующий адаптер %q", AdapterName)
			adapter = a2
		} else {
			return fmt.Errorf("создать Wintun-адаптер %q: %v (OpenAdapter: %v)", AdapterName, err, err2)
		}
	}
	v.adapter = adapter
	v.adapterOpened = true

	session, err := adapter.StartSession(RingSize)
	if err != nil {
		return fmt.Errorf("запустить сессию Wintun: %w", err)
	}
	v.session = session
	v.sessionStarted = true

	// Адаптер появляется в системе не мгновенно — ждём его ifIndex.
	for i := 0; i < 20; i++ {
		if idx, err := adapterIfIndex(); err == nil && idx > 0 {
			v.tunIndex = idx
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if v.tunIndex == 0 {
		return fmt.Errorf("не найден сетевой интерфейс %q после создания адаптера", AdapterName)
	}
	log.Printf("[VPN] Wintun-адаптер %q создан, ifIndex=%d", AdapterName, v.tunIndex)
	return v.configureInterface()
}

// configureInterface задаёт IP, MTU, метрику и DNS на TUN-адаптере.
func (v *Vpn) configureInterface() error {
	// IP-адрес клиента в туннельной подсети (шлюз 10.200.0.1 — на exit-сервере).
	if err := runCmd("netsh", "interface", "ipv4", "set", "address",
		"name="+AdapterName, "source=static", "address="+ClientIP, "mask="+ClientMask, "gateway=none"); err != nil {
		return fmt.Errorf("назначить IP %s: %w", ClientIP, err)
	}
	// MTU 1280: внешний пакет влазит в UDP 1500 с запасом на 3 слоя шифрования.
	if err := runCmd("netsh", "interface", "ipv4", "set", "subinterface",
		"interface="+AdapterName, "mtu=1280", "store=active"); err != nil {
		log.Printf("[VPN] предупреждение: MTU не установлен: %v", err)
	}
	// Низкая метрика интерфейса, чтобы default route через TUN победил физический.
	if err := runCmd("netsh", "interface", "ipv4", "set", "interface",
		"interface="+AdapterName, "metric=1"); err != nil {
		log.Printf("[VPN] предупреждение: метрика интерфейса не установлена: %v", err)
	}
	if v.opts.DNS != "" {
		if err := runCmd("netsh", "interface", "ipv4", "set", "dnsservers",
			"name="+AdapterName, "source=static", "address="+v.opts.DNS, "register=primary", "validate=no"); err != nil {
			log.Printf("[VPN] предупреждение: DNS не установлен: %v", err)
		}
	}
	return nil
}

// addRoutes добавляет bypass-маршруты до узлов TRN и default route в TUN.
func (v *Vpn) addRoutes() error {
	// 1) Узлы TRN (seed/entry/mid/exit) — напрямую через физический шлюз.
	for _, ip := range v.cli.BypassIPs() {
		if err := runCmd("route", "add", ip, "mask", "255.255.255.255",
			v.physGateway, "metric", "1", "if", strconv.Itoa(v.physIndex)); err != nil {
			log.Printf("[VPN] предупреждение: bypass-маршрут %s: %v", ip, err)
			continue
		}
		v.bypassIPs = append(v.bypassIPs, ip)
	}
	// 2) Default route — в TUN (весь остальной IPv4-трафик).
	if err := runCmd("netsh", "interface", "ipv4", "add", "route",
		"prefix=0.0.0.0/0", "interface="+AdapterName, "metric=1", "store=active"); err != nil {
		return fmt.Errorf("default route через %s: %w", AdapterName, err)
	}
	v.defaultRouteAdded = true
	// 3) Местные сайты и сервисы (подсети страны проживания) — напрямую через
	//    физический шлюз. Более специфичный префикс всегда побеждает default
	//    route в TUN, поэтому эти адреса уходят в физическую сеть (реальный IP).
	if v.opts.BypassLocal {
		prefixes := netfilter.LocalPrefixes(v.opts.LocalCountry, v.opts.CacheDir)
		netfilter.RefreshLocalPrefixesAsync(v.opts.LocalCountry, v.opts.CacheDir)
		if len(prefixes) > 0 {
			// Агрегация: плотные /16-блоки сворачиваются в один /16 — вместо
			// тысяч маршрутов добавляются десятки/сотни грубых (подключение
			// быстрее). Адреса внутри свёрнутых блоков тоже идут напрямую —
			// это подсети страны, поведение соответствует задаче обхода.
			before := len(prefixes)
			prefixes = netfilter.AggregateForExclude(prefixes, netfilter.DefaultExcludeDensity)
			added, existing, failed := netfilter.AddPhysicalRoutes(v.physIndex, v.physGateway, prefixes)
			v.localRoutes = added
			log.Printf("[VPN] местные сайты (%s): %d подсетей напрямую через физический шлюз (агрегировано с %d; добавлено %d, уже было %d, ошибок %d)",
				netfilter.NormalizeCountry(v.opts.LocalCountry), len(prefixes), before, len(added), existing, failed)
		} else {
			log.Printf("[VPN] предупреждение: список подсетей страны %q не найден — местные сайты пойдут через VPN (список загружается в фоне, переподключите VPN)",
				netfilter.NormalizeCountry(v.opts.LocalCountry))
		}
	}
	// 4) IPv6: если у физической сети есть IPv6, уводим ::/0 в TUN (пакеты
	//    дропаются в pumpOut) — иначе браузер ходил бы по IPv6 мимо VPN.
	if v.physHasIPv6 {
		if err := runCmd("netsh", "interface", "ipv6", "add", "route",
			"prefix=::/0", "interface="+AdapterName, "metric=1", "store=active"); err != nil {
			log.Printf("[VPN] предупреждение: IPv6 sink-маршрут не добавлен: %v", err)
		} else {
			v.ipv6Sink = true
		}
	}
	_ = runCmd("ipconfig", "/flushdns")
	return nil
}

// Cleanup снимает маршруты, завершает сессию и закрывает адаптер. Идемпотентен.
func (v *Vpn) Cleanup() {
	if len(v.localRoutes) > 0 {
		deleted, failed := netfilter.DeletePhysicalRoutes(v.physIndex, v.physGateway, v.localRoutes)
		if failed > 0 {
			log.Printf("[VPN] удаление маршрутов местных сайтов: удалено %d, ошибок %d", deleted, failed)
		}
		v.localRoutes = nil
	}
	if v.defaultRouteAdded {
		_ = runCmd("netsh", "interface", "ipv4", "delete", "route",
			"prefix=0.0.0.0/0", "interface="+AdapterName, "store=active")
		v.defaultRouteAdded = false
	}
	for _, ip := range v.bypassIPs {
		_ = runCmd("route", "delete", ip, "mask", "255.255.255.255")
	}
	v.bypassIPs = nil
	if v.ipv6Sink {
		_ = runCmd("netsh", "interface", "ipv6", "delete", "route",
			"prefix=::/0", "interface="+AdapterName, "store=active")
		v.ipv6Sink = false
	}
	if v.sessionStarted {
		v.session.End()
		v.sessionStarted = false
	}
	if v.adapterOpened {
		if err := v.adapter.Close(); err != nil {
			log.Printf("[VPN] закрытие адаптера: %v", err)
		}
		v.adapterOpened = false
	}
	_ = runCmd("ipconfig", "/flushdns")
}

// pumpOut читает IP-пакеты из TUN (от приложений) и шлёт их через TRN.
func (v *Vpn) pumpOut(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		pkt, err := v.session.ReceivePacket()
		if err != nil {
			if err == windows.ERROR_NO_MORE_ITEMS {
				// Кольцо пусто — ждём пакет (с таймаутом, чтобы заметить отмену).
				windows.WaitForSingleObject(v.session.ReadWaitEvent(), 200)
				continue
			}
			if err == windows.ERROR_HANDLE_EOF || err == windows.ERROR_INVALID_HANDLE {
				return
			}
			log.Printf("[VPN] чтение из TUN: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		// Копия обязательна: после Release буфер принадлежит Wintun.
		ip := make([]byte, len(pkt))
		copy(ip, pkt)
		v.session.ReleaseReceivePacket(pkt)
		if len(ip) < 20 || ip[0]>>4 != 4 {
			continue // IPv6 и мусор не туннелируем (IPv6 уведён в TUN и дропается)
		}
		// Блокировка рекламы и NAT виртуального DNS (см. netfilter.Filter):
		// заблокированный запрос получает локальный NXDOMAIN, не уходя в сеть.
		out, reply := v.filter.ProcessOutbound(ip)
		if len(reply) > 0 {
			v.writeTun(reply)
		}
		if len(out) == 0 {
			continue
		}
		if err := v.cli.SendTunnelPacket(out); err != nil {
			log.Printf("[VPN] отправка пакета в TRN: %v", err)
			continue
		}
		v.txFirst.Do(func() {
			log.Printf("[VPN] первый IP-пакет ушёл в туннель TRN (%d байт)", len(out))
		})
	}
}

// pumpIn читает IP-пакеты из TRN (ответы exit-шлюза) и пишет их в TUN.
func (v *Vpn) pumpIn(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case pkt := <-v.cli.TunnelPackets():
			// Ответы DNS от UpstreamDNS возвращаем приложению от имени VirtualDNS.
			pkt = v.filter.ProcessInbound(pkt)
			if len(pkt) == 0 || len(pkt) > wintun.PacketSizeMax {
				continue
			}
			if !v.writeTun(pkt) {
				continue // кольцо Wintun переполнено — дроп; вложенный TCP ретранслирует
			}
			v.rxFirst.Do(func() {
				log.Printf("[VPN] первый IP-пакет пришёл из туннеля TRN (%d байт)", len(pkt))
			})
		}
	}
}

// writeTun пишет IP-пакет в Wintun. Вызывается из pumpIn и pumpOut (локальные
// ответы DNS-фильтра), поэтому отправка сериализована sendMu.
func (v *Vpn) writeTun(pkt []byte) bool {
	v.sendMu.Lock()
	defer v.sendMu.Unlock()
	out, err := v.session.AllocateSendPacket(len(pkt))
	if err != nil {
		return false
	}
	copy(out, pkt)
	v.session.SendPacket(out)
	return true
}

// pumpKeepAlive держит сессию туннеля в тепле: раз в keepAliveInterval шлёт
// через TRN служебный ICMP-пакет к exit-шлюзу (fire-and-forget). Узлы при
// получении продлевают TTL сессии (скользящий TTL в SessionStore.Get), поэтому
// сессия не протухает, пока VPN включён (даже при простое). Ответ (echo reply
// от шлюза) потребляется pumpIn и игнорируется ОС. Отправка идёт через
// sendFlagged (сериализован setupMu, immutable-снимок сессии) — безопасно
// параллельно с pumpOut.
func (v *Vpn) pumpKeepAlive(ctx context.Context) {
	gwIP, _, err := net.ParseCIDR(tunnel.DefaultCIDR) // exit-шлюз (10.200.0.1)
	if err != nil {
		log.Printf("[VPN] keepalive: плохой CIDR шлюза %q: %v", tunnel.DefaultCIDR, err)
		return
	}
	gw := gwIP.To4()
	src := net.ParseIP(ClientIP).To4()
	if gw == nil || src == nil {
		return
	}
	ticker := time.NewTicker(keepAliveInterval)
	defer ticker.Stop()
	var seq uint16
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			seq++
			inner := tunnel.BuildICMPEcho(src, gw, 0x7a02, seq, []byte("trn-keepalive"))
			if err := v.cli.SendTunnelPacket(inner); err != nil {
				log.Printf("[VPN] keepalive: ошибка отправки: %v", err)
			}
		}
	}
}

// ---------- Вспомогательные функции Windows ----------

// EnsureElevated проверяет права администратора: без них Wintun (создание
// адаптера, маршруты, netsh) не сможет работать.
func EnsureElevated() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("VPN-режим требует прав администратора: запустите trn от имени администратора (UAC)")
	}
	return nil
}

// RelaunchElevated перезапускает текущий процесс с правами администратора
// через UAC (ShellExecuteW "runas"). Используется, когда --vpn запущен без
// прав: пользователь видит стандартное окно подтверждения, а сессия
// TRN работает в новом окне консоли. args — аргументы исходного запуска.
func RelaunchElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	params := strings.Join(args, " ")
	verb, _ := windows.UTF16PtrFromString("runas")
	filePtr, _ := windows.UTF16PtrFromString(exe)
	paramsPtr, _ := windows.UTF16PtrFromString(params)
	proc := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteW")
	r1, _, _ := proc.Call(
		0, // hwnd: новое окно
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(paramsPtr)),
		0, // рабочая папка = текущая
		1, // SW_SHOWNORMAL
	)
	// ShellExecuteW: запуск удался, если r1 > 32. Его lastErr ненадёжен
	// (бывает установлен даже при успехе), поэтому err не проверяем.
	if r1 <= 32 {
		return fmt.Errorf("повышение прав отклонено или недоступно (ShellExecuteW код %d)", r1)
	}
	return nil
}

// setCloseHandler выполняет fn при закрытии окна консоли / выключении
// системы (CTRL_CLOSE_EVENT=2, CTRL_SHUTDOWN_EVENT=6). Вызов блокирует
// закрытие окна до завершения отката маршрутов.
func setCloseHandler(fn func()) {
	const (
		ctrlCloseEvent    = 2
		ctrlShutdownEvent = 6
	)
	cb := syscall.NewCallback(func(ctrl uint32) uintptr {
		if ctrl == ctrlCloseEvent || ctrl == ctrlShutdownEvent {
			fn()
			os.Exit(0)
		}
		return 0
	})
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")
	proc.Call(cb, 1)
}

// ensureWintunDLL кладёт вшитую в бинарник wintun.dll рядом с exe: Wintun
// ищет DLL в каталоге приложения (LOAD_LIBRARY_SEARCH_APPLICATION_DIR).
func ensureWintunDLL() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("путь к exe: %w", err)
	}
	dllPath := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if data, err := os.ReadFile(dllPath); err == nil && len(data) == len(wintunDLL) {
		return nil // уже рядом
	}
	if err := os.WriteFile(dllPath, wintunDLL, 0o644); err != nil {
		return fmt.Errorf("записать wintun.dll рядом с exe (%s): %w — запустите trn из папки с правами на запись", dllPath, err)
	}
	return nil
}

func runningDriverVersion() uint32 {
	v, err := wintun.RunningVersion()
	if err != nil {
		return 0
	}
	return v
}

// physicalDefaultRoute находит физический маршрут по умолчанию (не TRN):
// ifIndex и шлюз. Использует PowerShell (Get-NetRoute).
func physicalDefaultRoute() (int, string, error) {
	const script = `$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne 'TRN' } | Sort-Object RouteMetric | Select-Object -First 1; if ($r) { "$($r.ifIndex)|$($r.NextHop)" }`
	out, err := ps(script)
	if err != nil {
		return 0, "", err
	}
	parts := strings.Split(strings.TrimSpace(out), "|")
	if len(parts) != 2 {
		return 0, "", fmt.Errorf("неожиданный ответ: %q", out)
	}
	idx, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, "", fmt.Errorf("ifIndex %q: %w", parts[0], err)
	}
	return idx, parts[1], nil
}

// hasPhysicalIPv6 сообщает, есть ли в системе физический IPv6 default route.
func hasPhysicalIPv6() bool {
	const script = `Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -ne 'TRN' -and $_.NextHop -ne '::' } | Select-Object -First 1 | ForEach-Object { $_.ifIndex }`
	out, err := ps(script)
	return err == nil && strings.TrimSpace(out) != ""
}

// adapterIfIndex возвращает ifIndex интерфейса с именем AdapterName.
func adapterIfIndex() (int, error) {
	out, err := ps(`$a = Get-NetAdapter -Name '` + AdapterName + `' -ErrorAction SilentlyContinue | Select-Object -First 1; if ($a) { $a.ifIndex }`)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(out))
}

func ps(script string) (string, error) {
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("powershell: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
