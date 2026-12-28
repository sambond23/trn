package internal

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"trn/internal/tunnel"
	"trn/proto/directory"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	// maxPlainPayload — максимальный размер открытого сообщения без фрагментации
	// (с учётом заголовков и трёх слоёв шифрования пакет гарантированно влазит в один UDP-датаграмм).
	maxPlainPayload = 1400
	// handshakeTimeout — сколько ждать HandshakeAck от exit-узла.
	handshakeTimeout = 10 * time.Second
)

type TRNClient struct {
	registry         *Registry
	pins             *PinStore
	bootNodes        []string // якоря реестра (собираются в Connect)
	bootstrapPort    int
	seedDomain       string // внешние seed-узлы (дополнительные якоря)
	seedPort         int
	exitCountry      string // желаемая страна exit-узла (для повторного выбора)
	entryCountry     string // желаемая страна entry-узла (для повторного выбора)
	registryRefresh  time.Duration // период фонового обновления реестра (0 = выкл)
	selectedExit     uint32
	selectedEntry    uint32
	session          *Session
	sessMu           sync.RWMutex // guard'ит указатель сессии; Session неизменяема после создания
	setupMu          sync.Mutex   // сериализует установку сессии (без двойных handshake)
	udpConn          *net.UDPConn // постоянный сокет: отправка и приём ответов
	pktCh            chan *Packet
	msgSeq           int          // номер сообщения в сессии (для групп фрагментов)
	lastSendTime     atomic.Int64 // unix nanos (атомарно: пишется отправителем, читается dropStaleSession)
	lastResponseTime atomic.Int64 // unix nanos
	respCount        atomic.Int64

	respMu     sync.Mutex
	onResponse func([]byte) // колбэк ответа (устанавливает мост; иначе печать в лог)

	// Стримы (туннель): реестр открытых клиентом стримов по streamID.
	streamsMu    sync.Mutex
	streams      map[uint32]*Stream
	nextStreamID uint32

	// IP-in-TRN туннель (VPN): входящие IP-пакеты от exit-шлюза.
	tunnelCh chan []byte
}

// getSession возвращает неизменяемый снимок указателя на сессию (nil, если
// сессии нет). читатели (recvLoop, отправители) берут снимок и дальше
// работают с ним без блокировки — Session после создания не мутируется.
func (c *TRNClient) getSession() *Session {
	c.sessMu.RLock()
	defer c.sessMu.RUnlock()
	return c.session
}

// setSession атомарно подменяет указатель сессии (nil — сброс).
func (c *TRNClient) setSession(s *Session) {
	c.sessMu.Lock()
	c.session = s
	c.sessMu.Unlock()
}

// responseGrace — если после отправки дольше этого времени не пришёл
// ответ, путь через exit считается подозрительным (UDP не обнаруживает
// потерю: мёртвый exit молча съедает пакеты), сессия сбрасывается.
const responseGrace = 20 * time.Second

func NewTRNClient(cfg *Config) *TRNClient {
	c := &TRNClient{
		registry:      NewRegistry(),
		pins:          NewPinStore(),
		bootNodes:     cfg.BootNodes, // явные якоря (могут быть пустыми)
		bootstrapPort: cfg.BootstrapPort,
		seedDomain:    cfg.SeedDomain,
		seedPort:      cfg.SeedPort,
		exitCountry:   cfg.ExitCountry,
		entryCountry:  cfg.EntryCountry,
		registryRefresh: cfg.RegistryRefresh,
		pktCh:         make(chan *Packet, 64),
		tunnelCh:      make(chan []byte, 256),
	}
	// Адреса на встречном (bootstrap) порту — TOFU: его владелец выборный
	c.pins.SetBootstrapPort(cfg.BootstrapPort)
	if cfg.Transport == "tls" {
		log.Printf("[Client] warning: TLS transport supported only between nodes; client uses UDP")
	}
	return c
}

// Registry возвращает реестр сети (для мобильных клиентов: список стран exit-узлов).
func (c *TRNClient) Registry() *Registry {
	return c.registry
}

// SetResponseCallback устанавливает обработчик ответов сети (используется
// WebSocket-мостом). Без него ответы печатаются в лог.
func (c *TRNClient) SetResponseCallback(fn func([]byte)) {
	c.respMu.Lock()
	defer c.respMu.Unlock()
	c.onResponse = fn
}

// Connect открывает локальный UDP-сокет (на него приходят ACK и ответы)
// и загружает реестр сети через gRPC (TLS + пиннинг) от bootstrap-узлов.
func (c *TRNClient) Connect() error {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return err
	}
	c.udpConn = conn
	go c.recvLoop()

	// Список якорей по приоритету: явная настройка (boot_nodes) →
	// TRN_SEED_DOMAIN → встроенные домены (аналог fallback directories
	// из Tor) → встречный порт этой машины → пользовательский seed_domain.
	anchors := append([]string{}, c.bootNodes...)
	if envSeed := seedDomainFromEnv(); envSeed != "" {
		anchors = append(anchors, envSeed)
	}
	anchors = append(anchors, defaultSeedDomains...)
	local := net.JoinHostPort("127.0.0.1", strconv.Itoa(c.bootstrapPort))
	anchors = append(anchors, local)
	if c.seedDomain != "" {
		anchors = append(anchors, resolveSeedDomains([]string{c.seedDomain}, c.seedPort)...)
	}
	seen := make(map[string]struct{}, len(anchors))
	deduped := anchors[:0]
	for _, a := range anchors {
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		deduped = append(deduped, a)
	}
	c.bootNodes = deduped

	if err := c.refreshRegistry(); err != nil {
		return err
	}
	// Роли распределяются ~15-20 секунд после запуска всех узлов;
	// если клиент запущен раньше — ждём появления ролей.
	c.waitRolesReady(20 * time.Second)
	if a, ok := c.registry.AnnouncerNode(); ok {
		log.Printf("[Client] network entry point (announcer): node %d at %s", a.ID, a.Address)
	}
	// Фоновое обновление реестра: без него LastSeen узлов протухает (30с),
	// GetNodes возвращает пустой список, и клиент теряет страны/маршрут.
	if c.registryRefresh > 0 {
		go c.registryRefreshLoop()
	}
	return nil
}

// registryRefreshLoop периодически подтягивает реестр из bootstrap-узлов,
// чтобы записи узлов не протухали (LastSeen > 30с → узел «мертв»).
func (c *TRNClient) registryRefreshLoop() {
	ticker := time.NewTicker(c.registryRefresh)
	defer ticker.Stop()
	for range ticker.C {
		if err := c.refreshRegistry(); err != nil {
			log.Printf("[Client] registry refresh failed (using cached): %v", err)
		}
	}
}

// waitRolesReady ждёт, пока в реестре появятся все три роли (entry/mid/exit),
// периодически обновляя реестр. Если роли не появились за timeout — выходит
// (следующий шаг сообщит понятную ошибку).
func (c *TRNClient) waitRolesReady(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for {
		if len(c.registry.GetNodes("entry", "")) > 0 &&
			len(c.registry.GetNodes("mid", "")) > 0 &&
			len(c.registry.GetNodes("exit", "")) > 0 {
			return
		}
		if !time.Now().Before(deadline) {
			return
		}
		log.Printf("[Client] network roles not ready yet, waiting up to %s ...", timeout)
		time.Sleep(2 * time.Second)
		if err := c.refreshRegistry(); err != nil {
			log.Printf("[Client] registry refresh failed while waiting: %v", err)
		}
	}
}

// refreshRegistry актуализирует реестр из bootstrap-узлов. Вызывается
// при подключении и перед каждой новой сессией: ключи узлов могли
// ротироваться с момента последней загрузки.
func (c *TRNClient) refreshRegistry() error {
	var lastErr error
	loaded := false
	for _, addr := range c.bootNodes {
		gconn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(ClientTLSConfig(c.pins, addr))))
		if err != nil {
			lastErr = err
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		resp, err := directory.NewDirectoryClient(gconn).SyncRegistry(ctx, &directory.SyncRequest{NodeId: 0})
		cancel()
		if err != nil {
			gconn.Close()
			lastErr = err
			log.Printf("[Client] sync from %s failed: %v", addr, err)
			continue
		}
		accepted := 0
		for _, pb := range resp.Nodes {
			info := FromProto(pb)
			// Отклоняем записи с невалидной подписью регистрации:
			// защита от подмены узлов в реестре
			if !verifyRegistration(info) {
				log.Printf("[Client] ignoring node %d: bad registration signature", info.ID)
				continue
			}
			c.registry.AddOrUpdate(info)
			// Доверенный TLS-отпечаток из подписанной записи перезаписывает TOFU-пин
			if info.TlsFP != [32]byte{} {
				c.pins.Add(info.GrpcAddr, info.TlsFP)
			}
			accepted++
		}
		gconn.Close()
		log.Printf("[Client] loaded %d nodes from %s (%d accepted)", len(resp.Nodes), addr, accepted)
		if accepted > 0 {
			loaded = true
			break
		}
	}
	if !loaded {
		return fmt.Errorf("no nodes discovered, last error: %v", lastErr)
	}
	return nil
}

// recvLoop читает входящие пакеты: handshake-ACK уходят в pktCh,
// ответы целевых серверов расшифровываются и печатаются.
func (c *TRNClient) recvLoop() {
	buf := make([]byte, 65536)
	for {
		n, _, err := c.udpConn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("[Client] recvLoop stopped: %v", err)
			return
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		pkt, err := UnmarshalPacket(data)
		if err != nil {
			log.Printf("[Client] bad packet: %v", err)
			continue
		}
		switch {
		case pkt.Flags&FlagHandshake != 0:
			select {
			case c.pktCh <- pkt:
			default:
				log.Printf("[Client] packet channel full, dropping packet")
			}
		case pkt.Flags&FlagReturn != 0:
			c.handleReturn(pkt)
		default:
			log.Printf("[Client] unexpected packet, flags=%d", pkt.Flags)
		}
	}
}

func (c *TRNClient) SelectExit(country string) (uint32, error) {
	nodes := c.registry.GetNodes("exit", country)
	if len(nodes) == 0 {
		return 0, fmt.Errorf("no exit nodes%s", formatCountry(country))
	}
	node := nodes[rand.Intn(len(nodes))]
	c.selectedExit = node.ID
	log.Printf("Selected exit %d in %s", node.ID, node.Country)
	return node.ID, nil
}

// SelectEntry выбирает entry-узел. Если entryCountry задан — ищет узлы этой
// страны; если пусто — любой доступный entry. Страна задаётся пользователем
// явно (entry_country в конфиге или настройках клиента), чтобы трафик до
// entry-узла был локальным (не тарифицировался как зарубежный).
func (c *TRNClient) SelectEntry(country string) (uint32, error) {
	entries := c.registry.GetNodes("entry", country)
	if len(entries) == 0 {
		return 0, fmt.Errorf("no entry nodes%s", formatCountry(country))
	}
	node := entries[rand.Intn(len(entries))]
	c.selectedEntry = node.ID
	log.Printf("Selected entry %d in %s", node.ID, node.Country)
	return node.ID, nil
}

// ensureEntry гарантирует, что selectedEntry указывает на живого entry-узла.
func (c *TRNClient) ensureEntry() error {
	if c.selectedEntry != 0 {
		if n, ok := c.registry.GetNode(c.selectedEntry); ok && time.Since(n.LastSeen) <= 30*time.Second {
			return nil
		}
		log.Printf("[Client] selected entry %d is stale, re-selecting", c.selectedEntry)
	}
	_, err := c.SelectEntry(c.entryCountry)
	return err
}

func formatCountry(country string) string {
	if country == "" {
		return ""
	}
	return " in " + country
}

// ensureExit гарантирует, что selectedExit указывает на живого exit-узла.
// Узел при перезапуске получает новый ID — старый выбор устаревает,
// поэтому при отсутствии или протухании записи (>30с) exit выбирается заново.
func (c *TRNClient) ensureExit() error {
	if c.selectedExit != 0 {
		if n, ok := c.registry.GetNode(c.selectedExit); ok && time.Since(n.LastSeen) <= 30*time.Second {
			return nil
		}
		log.Printf("[Client] selected exit %d is stale, re-selecting", c.selectedExit)
	}
	_, err := c.SelectExit(c.exitCountry)
	return err
}

// BuildRoute строит маршрут entry -> mid -> exit из разных узлов.
// Entry выбирается через ensureEntry (страна из entryCountry), mid — случайный
// из доступных, exit — из selectedExit.
//
// Проверка маршрута: если в сети более 3 подузлов (уникальных IP), то
// entry/mid/exit должны быть на РАЗНЫХ серверах (разные IP). Если всего
// 3 подузла на одном сервере — разрешено (тестовый режим).
func (c *TRNClient) BuildRoute() ([]uint32, error) {
	entries := c.registry.GetNodes("entry", "")
	mids := c.registry.GetNodes("mid", "")
	if len(entries) == 0 || len(mids) == 0 {
		return nil, fmt.Errorf("not enough nodes: entries=%d mids=%d (need at least 1 entry and 1 mid; "+
			"проверьте, что все узлы запущены и им прошло ~20 секунд)", len(entries), len(mids))
	}
	// Гарантируем, что entry выбран.
	if err := c.ensureEntry(); err != nil {
		return nil, fmt.Errorf("entry selection: %w", err)
	}
	exit, ok := c.registry.GetNode(c.selectedExit)
	if !ok {
		return nil, errors.New("exit not found")
	}
	// Entry из selectedEntry.
	entry, ok := c.registry.GetNode(c.selectedEntry)
	if !ok || entry.ID == exit.ID {
		// Fallback: если selectedEntry == exit или не найден — берём другой entry.
		for _, e := range entries {
			if e.ID != exit.ID {
				entry = e
				c.selectedEntry = e.ID
				break
			}
		}
		if entry == nil || entry.ID == exit.ID {
			return nil, errors.New("not enough distinct nodes for a route")
		}
	}
	var midNodes []*NodeInfo
	for _, m := range mids {
		if m.ID != exit.ID && m.ID != entry.ID {
			midNodes = append(midNodes, m)
		}
	}
	if len(midNodes) == 0 {
		return nil, errors.New("no mid node distinct from entry and exit")
	}
	mid := midNodes[rand.Intn(len(midNodes))]

	// Проверка: если в сети >3 подузлов (уникальных IP), маршрут должен быть
	// на разных серверах. Если все 3 подузла на одном IP — это тестовый режим,
	// разрешено (но только если всего 3 подузла в сети).
	allNodes := c.registry.GetAllNodes()
	uniqueIPs := make(map[string]bool)
	for _, n := range allNodes {
		ip := extractIP(n.Address)
		if ip != "" {
			uniqueIPs[ip] = true
		}
	}
	if len(uniqueIPs) > 3 {
		// В сети >3 уникальных IP — требуем разные сервера для entry/mid/exit.
		entryIP := extractIP(entry.Address)
		midIP := extractIP(mid.Address)
		exitIP := extractIP(exit.Address)
		if entryIP == midIP || midIP == exitIP || entryIP == exitIP {
			return nil, fmt.Errorf("route nodes must be on different servers when network has >3 nodes "+
				"(entry=%s mid=%s exit=%s — all on %s)", entry.Address, mid.Address, exit.Address, entryIP)
		}
	}

	route := []uint32{entry.ID, mid.ID, exit.ID}
	log.Printf("Built route: entry=%d (%s) mid=%d (%s) exit=%d (%s)", route[0], entry.Address, route[1], mid.Address, route[2], exit.Address)
	return route, nil
}

// extractIP извлекает IP из адреса "host:port" или "ip:port".
func extractIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr // если нет порта — возвращаем как есть
	}
	return host
}

// handshake отправляет HandshakeInit на entry-узел и ждёт HandshakeAck.
// Сессионные ключи генерируют сами узлы и присылают их в бандлах,
// упакованных на X25519(узел.priv, клиент.pub) — клиент знает свою
// приватную часть и распаковывает каждый бандл.
func (c *TRNClient) handshake(entry *NodeInfo, route []uint32) (*Session, error) {
	if len(route) < 3 {
		return nil, errors.New("need at least 3 nodes in route")
	}
	xPriv, xPub, err := GenerateX25519Keypair()
	if err != nil {
		return nil, err
	}
	edPub, edPriv, err := GenerateEd25519Keypair()
	if err != nil {
		return nil, err
	}
	sidBytes, err := randomBytes(4)
	if err != nil {
		return nil, err
	}
	sessionID := uint32(sidBytes[0])<<24 | uint32(sidBytes[1])<<16 | uint32(sidBytes[2])<<8 | uint32(sidBytes[3])

	routeBytes := make([]byte, len(route)*4)
	for i, id := range route {
		binary.BigEndian.PutUint32(routeBytes[i*4:], id)
	}

	init := &HandshakeInit{
		SessionID:   sessionID,
		TotalHops:   byte(len(route)),
		ExitNodeID:  c.selectedExit,
		ClientXPub:  xPub,
		ClientEdPub: edPub,
		Timestamp:   time.Now().UnixNano(),
		RouteVector: routeBytes,
	}
	init.Signature = Sign(edPriv, init.SigData())

	pkt := &Packet{
		Version:     Version,
		HopIndex:    0,
		TotalHops:   byte(len(route)),
		Flags:       FlagHandshake,
		SessionID:   sessionID,
		RouteVector: routeBytes,
		PayloadLen:  uint16(len(init.Marshal())),
		Payload:     init.Marshal(),
	}
	entryAddr, err := net.ResolveUDPAddr("udp", entry.Address)
	if err != nil {
		return nil, err
	}
	log.Printf("[Client] sending handshake to entry %s, sid=%d", entry.Address, sessionID)
	if _, err := c.udpConn.WriteToUDP(pkt.Marshal(), entryAddr); err != nil {
		return nil, err
	}

	deadline := time.After(handshakeTimeout)
	for {
		select {
		case pkt := <-c.pktCh:
			if pkt.SessionID != sessionID || pkt.Flags&FlagHandshake == 0 {
				continue
			}
			ack, err := UnmarshalHandshakeAck(pkt.Payload)
			if err != nil {
				return nil, fmt.Errorf("bad handshake ack: %v", err)
			}
			return c.unwrapBundles(ack, xPriv, route)
		case <-deadline:
			return nil, errors.New("handshake timeout: no ack from exit node")
		}
	}
}

// unwrapBundles проверяет подпись exit-узла и распаковывает сессионные ключи.
func (c *TRNClient) unwrapBundles(ack *HandshakeAck, xPriv [32]byte, route []uint32) (*Session, error) {
	exit, ok := c.registry.GetNode(route[len(route)-1])
	if !ok {
		return nil, errors.New("exit node not in registry")
	}
	if len(exit.PublicKey) == 0 {
		return nil, errors.New("exit node has no public key in registry")
	}
	if !Verify(exit.PublicKey, ack.SigData(), ack.Signature) {
		return nil, errors.New("bad exit signature on handshake ack")
	}
	keys := make([][]byte, len(route))
	for _, b := range ack.Bundles {
		pos := RoutePosition(packRoute(route), b.NodeID)
		if pos < 0 {
			return nil, fmt.Errorf("bundle from unknown node %d", b.NodeID)
		}
		node, ok := c.registry.GetNode(b.NodeID)
		if !ok {
			return nil, fmt.Errorf("node %d not in registry", b.NodeID)
		}
		sec, err := SharedSecret(xPriv, node.X25519Pub)
		if err != nil {
			return nil, err
		}
		key, err := DecryptLayer(sec[:], b.Blob)
		if err != nil {
			return nil, fmt.Errorf("cannot unwrap key for node %d: %v", b.NodeID, err)
		}
		keys[pos] = key
	}
	for i, k := range keys {
		if len(k) == 0 {
			return nil, fmt.Errorf("no session key for hop %d", i)
		}
	}
	log.Printf("[Client] handshake complete, session %d established", ack.SessionID)
	return &Session{
		ID:         ack.SessionID,
		Keys:       keys,
		RouteNodes: route,
		Expires:    time.Now().Add(SessionTTL),
	}, nil
}

func packRoute(route []uint32) []byte {
	buf := make([]byte, len(route)*4)
	for i, id := range route {
		binary.BigEndian.PutUint32(buf[i*4:], id)
	}
	return buf
}

// encryptOnion шифрует данные всеми слоями в обратном порядке:
// внешним оказывается слой exit-узла, entry снимает свой слой первым.
// Принимает снимок сессии (вызывается с immutable *Session).
func encryptOnion(sess *Session, data []byte) ([]byte, error) {
	enc := data
	for i := len(sess.Keys) - 1; i >= 0; i-- {
		var err error
		enc, err = EncryptLayer(sess.Keys[i], enc)
		if err != nil {
			return nil, err
		}
	}
	return enc, nil
}

func (c *TRNClient) SendData(data []byte) error {
	c.dropStaleSession()
	err := c.sendWithSession(data)
	if err != nil && c.getSession() != nil {
		// Ключи сессии устарели (например, узел ротировал ключи):
		// следующая отправка выполнит новый handshake со свежим реестром.
		log.Printf("[Client] session error (%v), re-handshake on next send", err)
		c.setSession(nil)
	}
	return err
}

// dropStaleSession сбрасывает сессию только когда путь реально мёртв:
//   - если ответы недавно приходили — путь живой, сессию НЕ рвём;
//   - отправляли давно (> responseGrace), а ответа так и не было — путь
//     мёртв, при следующей отправке пересоздадим сессию (со свежим реестром
//     и свежим exit).
//
// Реестр узла намеренно НЕ проверяем: LastSeen exit-узла у простаивающего
// клиента устаревает (gossip приходит не всегда) и ложно «убивал» рабочую
// сессию раз в час. Мёртвый путь надёжно детектится по отсутствию ответа на
// реально отправленные пакеты, а не по отставшим записям реестра.
func (c *TRNClient) dropStaleSession() {
	sess := c.getSession()
	if sess == nil || len(sess.RouteNodes) == 0 {
		return
	}
	if time.Since(time.Unix(0, c.lastResponseTime.Load())) <= responseGrace {
		return // путь живой: трафик ходит в обе стороны
	}
	send := time.Unix(0, c.lastSendTime.Load())
	resp := time.Unix(0, c.lastResponseTime.Load())
	if send.After(resp) && time.Since(send) > responseGrace {
		log.Printf("[Client] no response since last send, session path suspected dead, re-handshaking")
		c.setSession(nil)
	}
}

// DropSession принудительно сбрасывает сессию и выбор exit
// (следующая отправка выполнит новый handshake).
func (c *TRNClient) DropSession() {
	c.setSession(nil)
	c.selectedExit = 0
}

// ResponseCount — число полученных ответов (для режима --message).
func (c *TRNClient) ResponseCount() int64 {
	return c.respCount.Load()
}

func (c *TRNClient) sendWithSession(data []byte) error {
	// Новая сессия: или первый запуск, или израсходованы FragmentID
	// (1 байт: ~85 трёхфрагментных сообщений на сессию).
	if c.getSession() == nil || c.msgSeq >= 85 {
		if err := c.ensureSession(); err != nil {
			return err
		}
	}
	sess := c.getSession() // единый immutable-снимок на всю отправку
	if sess == nil {
		return errors.New("no active session")
	}

	if len(data) <= maxPlainPayload {
		enc, err := encryptOnion(sess, data)
		if err != nil {
			return err
		}
		return c.sendPacket(sess, c.makePacket(sess, 0, 1, 0, enc))
	}

	// Фрагментация Шамира: n=FragTotal частей, восстановление по FragThreshold.
	// Каждая часть шифруется луком отдельно и идёт отдельным пакетом,
	// поэтому entry/mid расшифровывают свой слой, а exit собирает части.
	frags, err := SplitData(data, FragTotal, FragThreshold)
	if err != nil {
		return err
	}
	for i, frag := range frags {
		enc, err := encryptOnion(sess, frag)
		if err != nil {
			return err
		}
		fragID := byte(c.msgSeq*int(FragTotal) + i)
		pkt := c.makePacket(sess, fragID, FragTotal, byte(FlagFragment), enc)
		if err := c.sendPacket(sess, pkt); err != nil {
			log.Printf("send fragment %d error: %v", i, err)
		}
	}
	c.msgSeq++
	return nil
}

// ensureSession строит новую сессию (обновляет реестр, ждёт роли, выбирает
// exit, handshakes с entry). Вызывается sendWithSession и OpenStream.
func (c *TRNClient) ensureSession() error {
	// Реестр мог устареть (ротация ключей, смена состава сети)
	if err := c.refreshRegistry(); err != nil {
		log.Printf("[Client] registry refresh failed (using cached): %v", err)
	}
	// Роли могли перераспределяться (узел перезапускался) — дождёмся
	c.waitRolesReady(20 * time.Second)
	// Выбранный exit мог умереть/перезапуститься — перепроверяем
	if err := c.ensureExit(); err != nil {
		return err
	}
	route, err := c.BuildRoute()
	if err != nil {
		return err
	}
	entry, ok := c.registry.GetNode(route[0])
	if !ok {
		return fmt.Errorf("entry node %d not found", route[0])
	}
	sess, err := c.handshake(entry, route)
	if err != nil {
		// Возможно, выбранный узел фактически мёртв, хотя запись ещё
		// не устарела: при следующей попытке exit будет перепроверен.
		c.selectedExit = 0
		return err
	}
	c.setSession(sess)
	c.msgSeq = 0
	return nil
}

func (c *TRNClient) makePacket(sess *Session, fragID, total, flags byte, payload []byte) *Packet {
	routeBytes := packRoute(sess.RouteNodes)
	return &Packet{
		Version:        Version,
		HopIndex:       0,
		TotalHops:      byte(len(sess.RouteNodes)),
		Flags:          Flags(flags),
		SessionID:      sess.ID,
		RouteVector:    routeBytes,
		FragmentID:     fragID,
		TotalFragments: total,
		PayloadLen:     uint16(len(payload)),
		Payload:        payload,
	}
}

func (c *TRNClient) sendPacket(sess *Session, pkt *Packet) error {
	entry, ok := c.registry.GetNode(sess.RouteNodes[0])
	if !ok {
		return errors.New("entry node not in registry")
	}
	entryAddr, err := net.ResolveUDPAddr("udp", entry.Address)
	if err != nil {
		return err
	}
	if _, err := c.udpConn.WriteToUDP(pkt.Marshal(), entryAddr); err != nil {
		return err
	}
	c.lastSendTime.Store(time.Now().UnixNano())
	return nil
}

// handleReturn расшифровывает ответ целевого сервера ключом exit-слоя.
// Пакеты со флагом FlagStream — сообщения стримов (туннель), они уходят
// в handleStreamMsg; остальные — обычный ответ (онResponse/печать).
func (c *TRNClient) handleReturn(pkt *Packet) {
	c.lastResponseTime.Store(time.Now().UnixNano())
	sess := c.getSession()
	if sess == nil || len(sess.Keys) == 0 {
		log.Printf("[Client] response received but no active session")
		return
	}
	key := sess.Keys[len(sess.Keys)-1]
	plain, err := DecryptLayer(key, pkt.Payload)
	if err != nil {
		log.Printf("[Client] failed to decrypt response: %v", err)
		return
	}
	if pkt.Flags&FlagTunnel != 0 {
		tp, terr := tunnel.UnmarshalPacket(plain)
		if terr != nil {
			log.Printf("[Client] bad tunnel packet in return: %v", terr)
			return
		}
		if tp.Type != tunnel.TypeReturn {
			return
		}
		select {
		case c.tunnelCh <- tp.Inner:
		default:
			// Буфер полон: дроп. Вложенный TCP ретранслирует потерю сам.
			log.Printf("[Client] tunnel receive buffer full, dropping %d-byte packet", len(tp.Inner))
		}
		return
	}
	if pkt.Flags&FlagStream != 0 {
		msg, merr := UnmarshalStreamMsg(plain)
		if merr != nil {
			log.Printf("[Client] bad stream message in return: %v", merr)
			return
		}
		c.handleStreamMsg(msg)
		return
	}
	c.respCount.Add(1)
	c.respMu.Lock()
	cb := c.onResponse
	c.respMu.Unlock()
	if cb != nil {
		cb(plain) // мост разберётся с доставкой в браузер
		return
	}
	fmt.Printf("[TRN] response (%d bytes): %s\n", len(plain), string(plain))
}

// ---------- Стримы (туннель) ----------

// OpenStream открывает двусторонний стрим к цели. host == "echo" —
// спец-цель для проверки стримов без внешней сети (exit эхоит данные).
// Иначе exit диалит host:port и проксирует байты. Блокируется до
// подтверждения открытия (OPEN_OK) или ~15с.
func (c *TRNClient) OpenStream(host string, port int) (*Stream, error) {
	c.streamsMu.Lock()
	c.nextStreamID++
	id := c.nextStreamID
	if c.streams == nil {
		c.streams = make(map[uint32]*Stream)
	}
	s := &Stream{
		ID:     id,
		cli:    c,
		dataCh: make(chan []byte, 64),
		openCh: make(chan error, 1),
		doneCh: make(chan struct{}),
	}
	c.streams[id] = s
	c.streamsMu.Unlock()

	if err := c.sendStreamMsg(&StreamMsg{Type: StreamOpen, StreamID: id, Body: streamOpenBody(host, port)}); err != nil {
		c.removeStream(id)
		return nil, err
	}
	select {
	case err := <-s.openCh:
		if err != nil {
			c.removeStream(id)
			s.markClosed()
			return nil, err
		}
		log.Printf("[Client] stream %d opened (target %s:%d)", id, host, port)
		return s, nil
	case <-time.After(15 * time.Second):
		c.removeStream(id)
		s.markClosed()
		return nil, errors.New("stream open timeout")
	}
}

// sendFlagged отправляет одиночный пакет с указанным флагом (FlagStream,
// FlagTunnel): установка сессии сериализована setupMu, шифрование/отправка
// работают с единым immutable-снимком сессии.
func (c *TRNClient) sendFlagged(payload []byte, flags Flags) error {
	c.setupMu.Lock()
	c.dropStaleSession()
	if c.getSession() == nil {
		err := c.ensureSession()
		c.setupMu.Unlock()
		if err != nil {
			return err
		}
	} else {
		c.setupMu.Unlock()
	}
	sess := c.getSession() // единый снимок на всю отправку
	if sess == nil {
		return errors.New("no active session")
	}
	enc, err := encryptOnion(sess, payload)
	if err != nil {
		return err
	}
	return c.sendPacket(sess, c.makePacket(sess, 0, 1, byte(flags), enc))
}

// sendStreamMsg отправляет сообщение стрима: лук-шифрование + FlagStream.
func (c *TRNClient) sendStreamMsg(msg *StreamMsg) error {
	return c.sendFlagged(msg.Marshal(), FlagStream)
}

// SendTunnelPacket отправляет целый IPv4-пакет через сеть TRN на exit-шлюз
// (IP-in-TRN). Ответы приходят в канал TunnelPackets.
func (c *TRNClient) SendTunnelPacket(inner []byte) error {
	if len(inner) < 20 || inner[0]>>4 != 4 {
		return errors.New("tunnel: expected IPv4 packet")
	}
	if len(inner) > tunnel.MaxInnerSize() {
		return fmt.Errorf("tunnel: packet too large (%d > %d)", len(inner), tunnel.MaxInnerSize())
	}
	tp := &tunnel.Packet{Type: tunnel.TypeData, Proto: tunnel.ProtoIPv4, Inner: inner}
	return c.sendFlagged(tp.Marshal(), FlagTunnel)
}

// TunnelPackets возвращает канал входящих IP-пакетов из туннеля.
func (c *TRNClient) TunnelPackets() <-chan []byte {
	return c.tunnelCh
}

// BypassIPs возвращает IPv4-адреса узлов сети и якорей (bootstrap/seed),
// которые VPN-клиент обязан пускать мимо туннеля (в физическую сеть):
// иначе клиент TRN сам себя загонит в туннель и потеряет связь с сетью.
func (c *TRNClient) BypassIPs() []string {
	seen := make(map[string]bool)
	var out []string
	addIP := func(ip net.IP) {
		v4 := ip.To4()
		if v4 == nil || ip.IsLoopback() {
			return
		}
		s := v4.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	hosts := make([]string, 0, len(c.bootNodes)+8)
	if c.registry != nil {
		for _, n := range c.registry.GetAllNodes() {
			hosts = append(hosts, n.Address)
		}
	}
	hosts = append(hosts, c.bootNodes...)
	for _, h := range hosts {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		h = strings.Trim(h, "[]")
		if ip := net.ParseIP(h); ip != nil {
			addIP(ip)
			continue
		}
		if ips, err := net.LookupIP(h); err == nil {
			for _, ip := range ips {
				addIP(ip)
			}
		}
	}
	return out
}

// handleStreamMsg маршрутизирует входящее сообщение стрима нужному потоку.
func (c *TRNClient) handleStreamMsg(msg *StreamMsg) {
	c.streamsMu.Lock()
	s := c.streams[msg.StreamID]
	c.streamsMu.Unlock()
	if s == nil {
		return // стрим уже закрыт
	}
	switch msg.Type {
	case StreamOpenOK:
		s.pushOpenResult(nil)
	case StreamOpenErr:
		s.pushOpenResult(fmt.Errorf("exit dial failed: %s", string(msg.Body)))
	case StreamData:
		s.pushData(msg.Body)
	case StreamClose, StreamReset:
		c.removeStream(msg.StreamID)
		s.markClosed()
	}
}

// removeStream убирает стрим из реестра (идемпотентно).
func (c *TRNClient) removeStream(id uint32) {
	c.streamsMu.Lock()
	delete(c.streams, id)
	c.streamsMu.Unlock()
}

func (c *TRNClient) Run() {
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Println("TRN Client ready. Enter message (or 'quit'):")
	for scanner.Scan() {
		line := scanner.Text()
		if line == "quit" {
			break
		}
		if line == "" {
			continue
		}
		if err := c.SendData([]byte(line)); err != nil {
			log.Printf("send error: %v", err)
		}
	}
	log.Printf("[Client] stdin closed (%v), exiting", scanner.Err())
}
