package internal

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"trn/internal/tunnel"
	"trn/proto/directory"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type NodeRole string

const (
	RoleEntry NodeRole = "entry"
	RoleMid   NodeRole = "mid"
	RoleExit  NodeRole = "exit"
	RoleIdle  NodeRole = "idle"
)

// minNodesForRoles — захардкоженный кворум: маршруту нужны три разных
// узла (entry/mid/exit), поэтому роли назначаются только когда в сети
// не меньше трёх активных узлов. Меньше — узел ждёт подключения новых.
const minNodesForRoles = 3

// ---------- Module interface ----------

// Module — обработчик трафика роли. Узел — это и сервер (слушает
// соединения и диспетчеризует пакеты активному модулю), и клиент
// (сам подключается к пирам: вступление, анонсы, gossip).
type Module interface {
	Role() NodeRole
	HandlePacket(data []byte, clientAddr net.Addr) error
	Stop()
}

// ---------- AddrMap ----------

// AddrMap — потокобезопасное соответствие ID узла -> адрес трафика.
type AddrMap struct {
	mu sync.RWMutex
	m  map[uint32]string
}

func NewAddrMap() *AddrMap {
	return &AddrMap{m: make(map[uint32]string)}
}

func (a *AddrMap) Set(id uint32, addr string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.m[id] = addr
}

func (a *AddrMap) Get(id uint32) (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	addr, ok := a.m[id]
	return addr, ok
}

func (a *AddrMap) SetAll(nodes []*NodeInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, node := range nodes {
		a.m[node.ID] = node.Address
	}
}

// ---------- moduleCore ----------

// moduleCore — общая логика обработки пакетов для всех ролей:
// handshake, обратная маршрутизация, пересылка. Приём соединений
// принадлежит узлу (единый слушатель), модуль — только обработчик.
type moduleCore struct {
	role      NodeRole
	nodeID    uint32
	identity  *NodeIdentity
	store     *SessionStore
	addrMap   *AddrMap
	pins      *PinStore
	transport string

	// udpReply — слушающий UDP-сокет узла (его data-порт). Через него
	// отправляются все UDP-ответы и пересылки: источник всегда совпадает
	// с адресом, на который клиент/пир слал запрос. Это критично для
	// клиентов за NAT: ответ с эфемерного порта NAT бы отбросил.
	udpReply *net.UDPConn
}

func (b *moduleCore) Role() NodeRole { return b.role }

// Stop освобождает ресурсы модуля (базовая реализация — no-op).
func (b *moduleCore) Stop() {}

// dialAndWrite отправляет данные на адрес с учётом настроенного транспорта.
// TLS-соединения проверяют отпечаток сертификата узла по PinStore.
// Для UDP используется слушающий сокет узла (udpReply), а не новый
// эфемерный: ответы клиенту должны приходить с того же порта, куда он слал.
func (b *moduleCore) dialAndWrite(addr string, data []byte) error {
	if b.transport != "tls" && b.udpReply != nil {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		_, err = b.udpReply.WriteToUDP(data, udpAddr)
		return err
	}
	var conn net.Conn
	var err error
	if b.transport == "tls" {
		conn, err = tls.Dial("tcp", addr, ClientTLSConfig(b.pins, addr))
	} else {
		conn, err = net.Dial("udp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(data)
	return err
}

// processInit проверяет HandshakeInit, генерирует сессионный ключ своего
// хопа, сохраняет сессию и добавляет свой ключ-бандл в init.
// Пакетный HopIndex должен совпадать с позицией узла в маршруте.
func (b *moduleCore) processInit(pkt *Packet, init *HandshakeInit) (*HandshakeInit, error) {
	pos := RoutePosition(init.RouteVector, b.nodeID)
	if pos < 0 {
		return nil, fmt.Errorf("[%s] node not in route", b.role)
	}
	if int(pkt.HopIndex) != pos {
		return nil, fmt.Errorf("[%s] handshake hop mismatch: packet=%d, position=%d", b.role, pkt.HopIndex, pos)
	}
	if !Verify(init.ClientEdPub, init.SigData(), init.Signature) {
		return nil, errors.New("bad client signature")
	}
	key, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	xPriv, _ := b.identity.X25519Keys()
	sec, err := SharedSecret(xPriv, init.ClientXPub)
	if err != nil {
		return nil, err
	}
	blob, err := EncryptLayer(sec[:], key)
	if err != nil {
		return nil, err
	}
	route := routeFromVector(init.RouteVector)
	sess := &Session{
		ID:         init.SessionID,
		RouteNodes: route,
		Keys:       make([][]byte, len(route)),
		Expires:    time.Now().Add(SessionTTL),
	}
	sess.Keys[pos] = key
	b.store.Put(sess)
	init.Bundles = append(init.Bundles, KeyBundle{NodeID: b.nodeID, Blob: blob})
	log.Printf("[%s] handshake session %d: stored session key at hop %d", b.role, init.SessionID, pos)
	return init, nil
}

// handleBackward обрабатывает пакеты, идущие обратно к клиенту
// (HandshakeAck или ответ): ретранслирует их по маршруту назад,
// а на позиции 0 (Entry) доставляет клиенту.
func (b *moduleCore) handleBackward(pkt *Packet) error {
	pos := int(pkt.HopIndex)
	if pos == 0 {
		sess, err := b.store.Get(pkt.SessionID)
		if err != nil {
			return err
		}
		addr := sess.ClientAddr
		if addr == "" {
			return errors.New("client address unknown")
		}
		log.Printf("[%s] delivering packet to client at %s", b.role, addr)
		return b.dialAndWrite(addr, pkt.Marshal())
	}
	return b.forwardPacket(pos-1, pkt, pkt.Payload, pkt.Flags)
}

// forwardPacket пересылает пакет на позицию nextPos маршрута,
// выставляя HopIndex = nextPos (позиция следующего держателя).
func (b *moduleCore) forwardPacket(nextPos int, pkt *Packet, payload []byte, flags Flags) error {
	nextID, ok := RouteID(pkt.RouteVector, nextPos)
	if !ok {
		return errors.New("no next hop")
	}
	addr, ok := b.addrMap.Get(nextID)
	if !ok {
		return fmt.Errorf("next hop address unknown (node %d)", nextID)
	}
	newPkt := &Packet{
		Version:        Version,
		HopIndex:       byte(nextPos),
		TotalHops:      pkt.TotalHops,
		Flags:          flags,
		SessionID:      pkt.SessionID,
		RouteVector:    pkt.RouteVector,
		FragmentID:     pkt.FragmentID,
		TotalFragments: pkt.TotalFragments,
		PayloadLen:     uint16(len(payload)),
		Payload:        payload,
	}
	log.Printf("[%s] forwarding %d bytes to node %d at %s", b.role, len(payload), nextID, addr)
	return b.dialAndWrite(addr, newPkt.Marshal())
}

func routeFromVector(routeVector []byte) []uint32 {
	route := make([]uint32, 0, len(routeVector)/4)
	for off := 0; off+4 <= len(routeVector); off += 4 {
		route = append(route, routeIDAt(routeVector, off))
	}
	return route
}

func routeIDAt(routeVector []byte, off int) uint32 {
	id, _ := RouteID(routeVector, off/4)
	return id
}

// isHandshakeInit — прямой (вперёд к exit) пакет handshake.
func isHandshakeInit(pkt *Packet) bool {
	return pkt.Flags&FlagHandshake != 0 && pkt.Flags&FlagReturn == 0
}

// ---------- Rate limiter ----------

// rateLimiter — скользящее окно по ключу (IP источника).
type rateLimiter struct {
	mu     sync.Mutex
	hits   map[string][]time.Time
	limit  int
	window time.Duration
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{hits: make(map[string][]time.Time), limit: limit, window: window}
}

func (rl *rateLimiter) allow(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.hits) > 4096 {
		rl.hits = make(map[string][]time.Time)
	}
	cutoff := now.Add(-rl.window)
	kept := rl.hits[key][:0]
	for _, t := range rl.hits[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.limit {
		rl.hits[key] = kept
		return false
	}
	rl.hits[key] = append(kept, now)
	return true
}

// ---------- EntryModule ----------
type EntryModule struct {
	moduleCore
	handshakeLimiter *rateLimiter
}

func NewEntryModule(store *SessionStore, addrMap *AddrMap, pins *PinStore, nodeID uint32, identity *NodeIdentity, transport string) *EntryModule {
	e := &EntryModule{
		moduleCore: moduleCore{
			role:      RoleEntry,
			nodeID:    nodeID,
			identity:  identity,
			store:     store,
			addrMap:   addrMap,
			pins:      pins,
			transport: transport,
		},
		// Не более 10 handshake-попыток в 10 секунд с одного источника
		handshakeLimiter: newRateLimiter(10, 10*time.Second),
	}
	return e
}

func (e *EntryModule) HandlePacket(data []byte, src net.Addr) error {
	pkt, err := UnmarshalPacket(data)
	if err != nil {
		return err
	}
	log.Printf("[Entry] received packet from %s, flags=%d, sid=%d", src, pkt.Flags, pkt.SessionID)
	switch {
	case isHandshakeInit(pkt):
		return e.handleHandshake(pkt, src)
	case pkt.Flags&FlagReturn != 0:
		return e.handleBackward(pkt)
	default:
		return e.handleData(pkt, src)
	}
}

func (e *EntryModule) handleHandshake(pkt *Packet, src net.Addr) error {
	if !e.handshakeLimiter.allow(src.String(), time.Now()) {
		return fmt.Errorf("handshake rate limit exceeded for %s", src)
	}
	init, err := UnmarshalHandshakeInit(pkt.Payload)
	if err != nil {
		return err
	}
	init, err = e.processInit(pkt, init)
	if err != nil {
		return err
	}
	// Запоминаем адрес клиента: по нему вернутся ACK и ответы.
	sess, err := e.store.Get(init.SessionID)
	if err != nil {
		return err
	}
	sess.ClientAddr = src.String()
	pos := RoutePosition(pkt.RouteVector, e.nodeID)
	return e.forwardPacket(pos+1, pkt, init.Marshal(), FlagHandshake)
}

func (e *EntryModule) handleData(pkt *Packet, src net.Addr) error {
	if pkt.HopIndex != 0 {
		return errors.New("not entry hop")
	}
	sess, err := e.store.Get(pkt.SessionID)
	if err != nil {
		return err
	}
	// Endpoint-роуминг: CGNAT клиента может поменять публичный порт в
	// любой момент. Каждый пакет клиента — сигнал, что ответы надо слать
	// на новый адрес; без этого после простоя ответы уходят в старый
	// (умерший) NAT-маппинг, и связь «теряется» до responseGrace+re-handshake.
	if addr := src.String(); addr != "" && sess.ClientAddr != addr {
		_ = e.store.TouchClientAddr(pkt.SessionID, addr)
	}
	plain, err := DecryptLayer(sess.Keys[0], pkt.Payload)
	if err != nil {
		return err
	}
	return e.forwardPacket(1, pkt, plain, pkt.Flags)
}

// ---------- MidModule ----------
type MidModule struct {
	moduleCore
}

func NewMidModule(store *SessionStore, addrMap *AddrMap, pins *PinStore, nodeID uint32, identity *NodeIdentity, transport string) *MidModule {
	return &MidModule{moduleCore: moduleCore{
		role:      RoleMid,
		nodeID:    nodeID,
		identity:  identity,
		store:     store,
		addrMap:   addrMap,
		pins:      pins,
		transport: transport,
	}}
}

func (m *MidModule) HandlePacket(data []byte, src net.Addr) error {
	pkt, err := UnmarshalPacket(data)
	if err != nil {
		return err
	}
	log.Printf("[Mid] received packet from %s, flags=%d, sid=%d", src, pkt.Flags, pkt.SessionID)
	switch {
	case isHandshakeInit(pkt):
		return m.handleHandshake(pkt)
	case pkt.Flags&FlagReturn != 0:
		return m.handleBackward(pkt)
	default:
		return m.handleData(pkt)
	}
}

func (m *MidModule) handleHandshake(pkt *Packet) error {
	init, err := UnmarshalHandshakeInit(pkt.Payload)
	if err != nil {
		return err
	}
	init, err = m.processInit(pkt, init)
	if err != nil {
		return err
	}
	pos := RoutePosition(pkt.RouteVector, m.nodeID)
	return m.forwardPacket(pos+1, pkt, init.Marshal(), FlagHandshake)
}

func (m *MidModule) handleData(pkt *Packet) error {
	if pkt.HopIndex < 1 || pkt.HopIndex >= pkt.TotalHops-1 {
		return errors.New("invalid hop for mid")
	}
	sess, err := m.store.Get(pkt.SessionID)
	if err != nil {
		return err
	}
	plain, err := DecryptLayer(sess.Keys[pkt.HopIndex], pkt.Payload)
	if err != nil {
		return err
	}
	pos := RoutePosition(pkt.RouteVector, m.nodeID)
	return m.forwardPacket(pos+1, pkt, plain, pkt.Flags)
}

// ---------- ExitModule ----------
type ExitModule struct {
	moduleCore
	targetAddr string
	fragsMu    sync.Mutex
	frags      map[uint32]map[byte]map[byte][]byte // sid -> группа -> индекс -> данные

	// Стримы (туннель): ключ — (sessionID, streamID), см. streamKey.
	streamsMu sync.Mutex
	streams   map[uint64]*exitStream

	// IP-in-TRN туннель: TUN+NAT шлюз и карта виртуальных IP клиентов.
	tunnelExit     bool
	tunnelTun      string
	tunnelCIDR     string
	tunnelExt      string
	tunnelMu       sync.Mutex
	tunnelGw       *tunnel.ExitGateway
	tunnelClients  map[string]*tunnelClient // src IP клиента -> маршрут ответа
	tunnelSetupErr error
	tunnelRetryAt  time.Time
}

// tunnelClient — маршрут возврата IP-ответов конкретному клиенту туннеля.
type tunnelClient struct {
	sessionID uint32
	route     []byte // копия RouteVector
	key       []byte // ключ exit-слоя сессии
	lastSeen  time.Time
}

// tunnelClientTTL — сколько хранить маршрут возврата без пакетов от клиента.
// После обрыва клиента его NAT-потоки (ESTABLISHED в conntrack живёт до
// 5 суток) продолжают доставлять ответы в TUN; без TTL мёртвая запись вечно
// генерирует бесполезный трафик через сеть до entry-узла. Реальный клиент
// обновляет lastSeen каждым своим пакетом (ACK, DNS и т.п.).
const tunnelClientTTL = 10 * time.Minute

func NewExitModule(store *SessionStore, addrMap *AddrMap, pins *PinStore, nodeID uint32, identity *NodeIdentity, targetAddr, transport string, tunnelExit bool, tunnelTun, tunnelCIDR, tunnelExt string) *ExitModule {
	return &ExitModule{
		moduleCore: moduleCore{
			role:      RoleExit,
			nodeID:    nodeID,
			identity:  identity,
			store:     store,
			addrMap:   addrMap,
			pins:      pins,
			transport: transport,
		},
		targetAddr:    targetAddr,
		frags:         make(map[uint32]map[byte]map[byte][]byte),
		streams:       make(map[uint64]*exitStream),
		tunnelExit:    tunnelExit,
		tunnelTun:     tunnelTun,
		tunnelCIDR:    tunnelCIDR,
		tunnelExt:     tunnelExt,
		tunnelClients: make(map[string]*tunnelClient),
	}
}

func (x *ExitModule) HandlePacket(data []byte, src net.Addr) error {
	pkt, err := UnmarshalPacket(data)
	if err != nil {
		return err
	}
	log.Printf("[Exit] received packet from %s, flags=%d, sid=%d", src, pkt.Flags, pkt.SessionID)
	switch {
	case isHandshakeInit(pkt):
		return x.handleHandshake(pkt)
	case pkt.Flags&FlagReturn != 0:
		return nil // обратные пакеты от клиента сюда не приходят
	default:
		return x.handleData(pkt)
	}
}

func (x *ExitModule) handleHandshake(pkt *Packet) error {
	init, err := UnmarshalHandshakeInit(pkt.Payload)
	if err != nil {
		return err
	}
	init, err = x.processInit(pkt, init)
	if err != nil {
		return err
	}
	ack := &HandshakeAck{
		SessionID: init.SessionID,
		Bundles:   init.Bundles, // включает бандлы entry, mid и свой
	}
	_, xEdPriv := x.identity.EdKeys()
	ack.Signature = Sign(xEdPriv, ack.SigData())
	pos := RoutePosition(pkt.RouteVector, x.nodeID)
	if pos == 0 {
		return errors.New("exit is first hop, no path back")
	}
	return x.forwardPacket(pos-1, pkt, ack.Marshal(), FlagHandshake|FlagReturn)
}

func (x *ExitModule) handleData(pkt *Packet) error {
	if pkt.HopIndex != pkt.TotalHops-1 {
		return errors.New("not exit hop")
	}
	sess, err := x.store.Get(pkt.SessionID)
	if err != nil {
		return err
	}
	key := sess.Keys[pkt.HopIndex]
	plain, err := DecryptLayer(key, pkt.Payload)
	if err != nil {
		return err
	}
	if pkt.Flags&FlagTunnel != 0 {
		x.handleTunnel(pkt, plain, key)
		return nil
	}
	if pkt.Flags&FlagStream != 0 {
		x.handleStream(pkt, plain, key)
		return nil
	}
	if pkt.Flags&FlagFragment != 0 {
		x.handleFragment(pkt, plain)
		return nil
	}
	x.sendToTarget(plain, pkt, key)
	return nil
}

// handleFragment собирает фрагменты сообщения.
// FragmentID = seq*FragTotal + index, где index — позиционный индекс
// части в схеме Шамира (x = index+1), seq — номер сообщения в сессии.
func (x *ExitModule) handleFragment(pkt *Packet, plain []byte) {
	x.fragsMu.Lock()
	if len(x.frags) > 256 {
		// Защита от накопления мусора: сбрасываем хранилище фрагментов
		x.frags = make(map[uint32]map[byte]map[byte][]byte)
	}
	if x.frags[pkt.SessionID] == nil {
		x.frags[pkt.SessionID] = make(map[byte]map[byte][]byte)
	}
	group := pkt.FragmentID / FragTotal
	index := pkt.FragmentID % FragTotal
	g := x.frags[pkt.SessionID]
	if len(g) >= 8 {
		// Не более 8 групп фрагментов на сессию
		g = make(map[byte]map[byte][]byte)
		x.frags[pkt.SessionID] = g
	}
	if g[group] == nil {
		g[group] = make(map[byte][]byte)
	}
	g[group][index] = plain
	var parts [][]byte
	var indices []byte
	complete := false
	if len(g[group]) >= int(FragThreshold) {
		for i := byte(0); i < FragTotal; i++ {
			if d, ok := g[group][i]; ok {
				parts = append(parts, d)
				indices = append(indices, i)
				if len(parts) == int(FragThreshold) {
					break
				}
			}
		}
		complete = true
		delete(g, group)
	}
	x.fragsMu.Unlock()

	if !complete {
		log.Printf("[Exit] fragment %d/%d of group %d received (sid=%d), waiting for more",
			index, FragTotal, group, pkt.SessionID)
		return
	}
	full, err := CombineFragments(parts, indices)
	if err != nil {
		log.Printf("[Exit] fragment combine failed: %v", err)
		return
	}
	x.sendToTarget(full, pkt, sessKeys(x, pkt))
}

// sessKeys возвращает ключ exit-слоя сессии для шифрования ответа.
func sessKeys(x *ExitModule, pkt *Packet) []byte {
	sess, err := x.store.Get(pkt.SessionID)
	if err != nil {
		return nil
	}
	return sess.Keys[pkt.HopIndex]
}

func (x *ExitModule) sendToTarget(data []byte, pkt *Packet, key []byte) {
	if x.targetAddr == "" {
		// Демо-режим: внешнего назначения нет — exit печатает сообщение
		// в свой лог и подтверждает его доставку клиенту (TRN-ACK).
		preview := string(data)
		if len(preview) > 200 {
			preview = preview[:200] + "..."
		}
		log.Printf("[Exit] DEMO: received %d bytes: %s", len(data), preview)
		x.sendResponse(pkt, key, []byte(fmt.Sprintf("TRN-ACK: received %d bytes", len(data))))
		return
	}
	conn, err := net.DialTimeout("tcp", x.targetAddr, 10*time.Second)
	if err != nil {
		log.Printf("[Exit] dial %s failed: %v", x.targetAddr, err)
		return
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(data); err != nil {
		log.Printf("[Exit] write to %s failed: %v", x.targetAddr, err)
		return
	}
	log.Printf("[Exit] data sent to %s, waiting for response...", x.targetAddr)

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 65536)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		log.Printf("[Exit] no response from %s: %v", x.targetAddr, err)
		return
	}
	x.sendResponse(pkt, key, buf[:n])
}

// sendResponse шифрует ответ ключом exit-слоя (расшифрует только клиент,
// entry/mid пересылают его вслепую) и отправляет по маршруту обратно.
func (x *ExitModule) sendResponse(pkt *Packet, key []byte, resp []byte) {
	if key == nil {
		log.Printf("[Exit] session key missing, response dropped")
		return
	}
	enc, err := EncryptLayer(key, resp)
	if err != nil {
		log.Printf("[Exit] response encryption failed: %v", err)
		return
	}
	pos := RoutePosition(pkt.RouteVector, x.nodeID)
	if pos == 0 {
		log.Printf("[Exit] no path back to client")
		return
	}
	if err := x.forwardPacket(pos-1, pkt, enc, FlagReturn); err != nil {
		log.Printf("[Exit] failed to send response back: %v", err)
		return
	}
	log.Printf("[Exit] response (%d bytes) sent back to client", len(resp))
}

// ---------- IP-in-TRN туннель (VPN) ----------

// handleTunnel принимает вложенный IP-пакет клиента, запоминает маршрут
// возврата для его виртуального IP и инжектит пакет в TUN-шлюз. Дальше
// пакет идёт в интернет обычным форвардингом Linux с NAT.
func (x *ExitModule) handleTunnel(pkt *Packet, plain, key []byte) {
	if !x.tunnelExit {
		log.Printf("[Exit/Tunnel] received tunnel packet, but tunnel_exit is disabled")
		return
	}
	tp, err := tunnel.UnmarshalPacket(plain)
	if err != nil {
		log.Printf("[Exit/Tunnel] bad tunnel packet: %v", err)
		return
	}
	if tp.Type != tunnel.TypeData {
		return
	}
	if len(tp.Inner) < 20 || tp.Inner[0]>>4 != 4 {
		log.Printf("[Exit/Tunnel] unsupported inner packet (len=%d)", len(tp.Inner))
		return
	}
	srcIP := net.IP(tp.Inner[12:16]).String()
	dstIP := net.IP(tp.Inner[16:20]).String()

	x.tunnelMu.Lock()
	_, known := x.tunnelClients[srcIP]
	x.tunnelClients[srcIP] = &tunnelClient{
		sessionID: pkt.SessionID,
		route:     append([]byte(nil), pkt.RouteVector...),
		key:       append([]byte(nil), key...),
		lastSeen:  time.Now(),
	}
	x.tunnelMu.Unlock()
	if !known {
		log.Printf("[Exit/Tunnel] client %s registered (session %d), first target %s", srcIP, pkt.SessionID, dstIP)
	}

	gw, err := x.ensureTunnelGateway()
	if err != nil {
		log.Printf("[Exit/Tunnel] gateway setup failed: %v", err)
		return
	}
	if err := gw.WritePacket(tp.Inner); err != nil {
		log.Printf("[Exit/Tunnel] inject %s -> %s failed: %v", srcIP, dstIP, err)
	}
}

// ensureTunnelGateway лениво поднимает TUN+NAT при первом туннельном
// пакете (роль exit могла достаться этому узлу уже после старта).
func (x *ExitModule) ensureTunnelGateway() (*tunnel.ExitGateway, error) {
	x.tunnelMu.Lock()
	defer x.tunnelMu.Unlock()
	if x.tunnelGw != nil {
		return x.tunnelGw, nil
	}
	if time.Now().Before(x.tunnelRetryAt) {
		return nil, x.tunnelSetupErr
	}
	gw := tunnel.NewExitGateway(x.tunnelTun, x.tunnelCIDR, x.tunnelExt)
	if err := gw.Setup(); err != nil {
		x.tunnelSetupErr = err
		x.tunnelRetryAt = time.Now().Add(10 * time.Second)
		return nil, err
	}
	x.tunnelGw = gw
	go x.tunnelReadLoop(gw)
	log.Printf("[Exit/Tunnel] gateway up: tun=%s cidr=%s ext=%s", x.tunnelTun, x.tunnelCIDR, x.tunnelExt)
	return gw, nil
}

// tunnelReadLoop читает ответы из TUN (из интернета) и отправляет их
// клиенту, которому принадлежит IP назначения.
func (x *ExitModule) tunnelReadLoop(gw *tunnel.ExitGateway) {
	buf := make([]byte, 65535)
	for {
		n, err := gw.ReadPacket(buf)
		if err != nil {
			log.Printf("[Exit/Tunnel] read from tun: %v", err)
			return
		}
		if n < 20 || buf[0]>>4 != 4 {
			continue
		}
		inner := make([]byte, n)
		copy(inner, buf[:n])
		x.sendTunnelReply(inner)
	}
}

// sendTunnelReply заворачивает IP-ответ в tunnel.Packet, шифрует ключом
// exit-слоя и отправляет по сохранённому маршруту обратно клиенту.
func (x *ExitModule) sendTunnelReply(inner []byte) {
	dstIP := net.IP(inner[16:20]).String()
	x.tunnelMu.Lock()
	cl := x.tunnelClients[dstIP]
	if cl != nil && time.Since(cl.lastSeen) > tunnelClientTTL {
		// Клиент молчит > TTL: его процесс мёртв, а NAT-потоки ещё живут
		// в conntrack. Удаляем маршрут возврата, чтобы не слать мусор
		// в мёртвую сессию через всю сеть.
		delete(x.tunnelClients, dstIP)
		cl = nil
		log.Printf("[Exit/Tunnel] expired client %s removed (no packets for %s)", dstIP, tunnelClientTTL)
	}
	x.tunnelMu.Unlock()
	if cl == nil {
		return // ответ для неизвестного/закрытого клиента
	}
	tp := &tunnel.Packet{Type: tunnel.TypeReturn, Proto: tunnel.ProtoIPv4, Inner: inner}
	enc, err := EncryptLayer(cl.key, tp.Marshal())
	if err != nil {
		log.Printf("[Exit/Tunnel] reply encryption failed: %v", err)
		return
	}
	pos := RoutePosition(cl.route, x.nodeID)
	if pos <= 0 {
		return
	}
	pkt := &Packet{
		Version:     Version,
		HopIndex:    byte(pos),
		TotalHops:   byte(len(cl.route) / 4),
		Flags:       FlagTunnel | FlagReturn,
		SessionID:   cl.sessionID,
		RouteVector: cl.route,
	}
	if err := x.forwardPacket(pos-1, pkt, enc, FlagTunnel|FlagReturn); err != nil {
		log.Printf("[Exit/Tunnel] reply forward failed: %v", err)
	}
}

// ---------- Стримы (туннель) ----------

// streamKey объединяет (sessionID, streamID) в уникальный ключ стрима:
// streamID assigns per-client, поэтому в глобальном реестре exit они
// могут коллидировать между разными сессиями.
func streamKey(sessionID, streamID uint32) uint64 {
	return uint64(sessionID)<<32 | uint64(streamID)
}

// handleStream разбирает сообщение стрима и маршрутизирует его.
func (x *ExitModule) handleStream(pkt *Packet, plain []byte, key []byte) {
	msg, err := UnmarshalStreamMsg(plain)
	if err != nil {
		log.Printf("[Exit/Stream] bad stream msg: %v", err)
		return
	}
	k := streamKey(pkt.SessionID, msg.StreamID)
	switch msg.Type {
	case StreamOpen:
		x.streamOpen(pkt, key, msg)
	case StreamData:
		x.streamsMu.Lock()
		st := x.streams[k]
		x.streamsMu.Unlock()
		if st == nil {
			return // стрим уже закрыт или неизвестен
		}
		if _, werr := st.writeConn.Write(msg.Body); werr != nil {
			log.Printf("[Exit/Stream] write to target failed: %v", werr)
			x.closeExitStream(k, st, StreamReset)
		}
	case StreamClose:
		x.streamsMu.Lock()
		st := x.streams[k]
		delete(x.streams, k)
		x.streamsMu.Unlock()
		if st != nil {
			st.writeConn.Close()
			if st.readConn != st.writeConn {
				st.readConn.Close()
			}
			log.Printf("[Exit/Stream] stream %d closed by client", msg.StreamID)
		}
	default:
		log.Printf("[Exit/Stream] unknown stream msg type %d", msg.Type)
	}
}

// streamOpen обрабатывает запрос на открытие стрима: диалит цель (или
// создаёт эхо-pipe), шлёт OPEN_OK и запускает стриминг ответа обратно.
func (x *ExitModule) streamOpen(pkt *Packet, key []byte, msg *StreamMsg) {
	target := string(msg.Body)
	k := streamKey(pkt.SessionID, msg.StreamID)

	var writeConn, readConn net.Conn
	if target == "echo" {
		// Спец-цель для проверки стримов без внешней сети: in-memory pipe.
		a, b := net.Pipe()
		writeConn, readConn = a, b
	} else {
		conn, err := net.DialTimeout("tcp", target, 10*time.Second)
		if err != nil {
			log.Printf("[Exit/Stream] dial %s failed: %v", target, err)
			x.sendStreamMsg(pkt, key, &StreamMsg{Type: StreamOpenErr, StreamID: msg.StreamID, Body: []byte(err.Error())})
			return
		}
		writeConn, readConn = conn, conn
	}

	st := &exitStream{
		streamID:  msg.StreamID,
		writeConn: writeConn,
		readConn:  readConn,
		sessionID: pkt.SessionID,
		key:       key,
		routeVec:  pkt.RouteVector,
		hopIndex:  pkt.HopIndex,
	}
	x.streamsMu.Lock()
	if len(x.streams) > 1024 {
		// защита от накопления: чистим закрытые/старые
		for kk, s := range x.streams {
			s.writeConn.Close()
			if s.readConn != s.writeConn {
				s.readConn.Close()
			}
			delete(x.streams, kk)
		}
	}
	x.streams[k] = st
	x.streamsMu.Unlock()

	if err := x.sendStreamMsg(pkt, key, &StreamMsg{Type: StreamOpenOK, StreamID: msg.StreamID}); err != nil {
		log.Printf("[Exit/Stream] OPEN_OK send failed: %v", err)
	}
	log.Printf("[Exit/Stream] stream %d opened to %s (sid=%d)", msg.StreamID, target, pkt.SessionID)
	go x.proxyStreamDownstream(k, st, pkt)
}

// proxyStreamDownstream читает ответ цели и стримит его клиенту пакетами
// STREAM_DATA; при закрытии цели шлёт STREAM_CLOSE и убирает стрим.
func (x *ExitModule) proxyStreamDownstream(k uint64, st *exitStream, pkt *Packet) {
	buf := make([]byte, MaxStreamChunk)
	for {
		n, err := st.readConn.Read(buf)
		if n > 0 {
			data := make([]byte, n)
			copy(data, buf[:n])
			m := &StreamMsg{Type: StreamData, StreamID: st.streamID, Body: data}
			if serr := x.sendStreamMsg(pkt, st.key, m); serr != nil {
				log.Printf("[Exit/Stream] downstream send failed: %v", serr)
			}
		}
		if err != nil {
			x.closeExitStream(k, st, StreamClose)
			return
		}
	}
}

// closeExitStream закрывает соединение цели и (опционально) сообщает
// клиенту о завершении стрима.
func (x *ExitModule) closeExitStream(k uint64, st *exitStream, notify byte) {
	x.streamsMu.Lock()
	delete(x.streams, k)
	x.streamsMu.Unlock()
	st.writeConn.Close()
	if st.readConn != st.writeConn {
		st.readConn.Close()
	}
	if notify != 0 {
		_ = x.sendStreamMsg(pktForStream(st), st.key, &StreamMsg{Type: notify, StreamID: st.streamID})
	}
	log.Printf("[Exit/Stream] stream %d closed (sid=%d)", st.streamID, st.sessionID)
}

// pktForStream восстанавливает минимальный пакет для обратной маршрутизации
// (нужны только RouteVector и позиция exit).
func pktForStream(st *exitStream) *Packet {
	return &Packet{
		Version:     Version,
		HopIndex:    st.hopIndex,
		TotalHops:   byte(len(st.routeVec) / 4),
		Flags:       FlagReturn | FlagStream,
		SessionID:   st.sessionID,
		RouteVector: st.routeVec,
	}
}

// sendStreamMsg шифрует сообщение стрима ключом exit-слоя и отправляет
// клиенту по маршруту обратно (пакет FlagReturn|FlagStream).
func (x *ExitModule) sendStreamMsg(pkt *Packet, key []byte, msg *StreamMsg) error {
	if key == nil {
		return errors.New("session key missing")
	}
	enc, err := EncryptLayer(key, msg.Marshal())
	if err != nil {
		return err
	}
	pos := RoutePosition(pkt.RouteVector, x.nodeID)
	if pos == 0 {
		return errors.New("no path back to client")
	}
	return x.forwardPacket(pos-1, pkt, enc, FlagReturn|FlagStream)
}

// ---------- Balancer ----------
type Balancer struct {
	mu           sync.RWMutex
	nodeID       uint32
	registry     *Registry
	maxLoad      float64
	activateFunc func(role string) error
	stopCh       chan struct{}
}

func NewBalancer(nodeID uint32, reg *Registry, maxLoad float64, activate func(string) error) *Balancer {
	b := &Balancer{
		nodeID:       nodeID,
		registry:     reg,
		maxLoad:      maxLoad,
		activateFunc: activate,
		stopCh:       make(chan struct{}),
	}
	go b.loop()
	return b
}

func (b *Balancer) Stop() { close(b.stopCh) }

func (b *Balancer) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			// TODO: балансировка ролей по нагрузке (реестр содержит Load).
		case <-b.stopCh:
			return
		}
	}
}

// ---------- UniversalNode ----------
//
// Узел одновременно сервер и клиент:
//   - сервер: слушает gRPC (реестр/gossip/регистрация), трафик роли
//     и, если доступен, встречный bootstrap-порт сети;
//   - клиент: сам подключается к существующим узлам — сначала к
//     встречному порту на своей машине, затем к внешним seed-узлам.
//
// Порты трафика и gRPC выбираются ОС автоматически (конфиг опционален),
// поэтому несколько узлов на одной машине не конфликтуют.
type UniversalNode struct {
	directory.UnimplementedDirectoryServer
	mu              sync.RWMutex
	currentRole     NodeRole
	modules         map[NodeRole]Module
	activeModule    Module
	sessionStore    *SessionStore
	nodeID          uint32
	identity        *NodeIdentity
	registry        *Registry
	gossip          *Gossip
	discovery       *Discovery
	grpcServer      *grpc.Server
	grpcLis         net.Listener // основной gRPC-слушатель
	grpcAddr        string       // фактический публичный gRPC-адрес (host:port)
	dataListen      string       // bind-адрес трафика (опционально фиксированный)
	dataLis         net.Listener // TLS-слушатель трафика (transport=tls) или nil
	dataConn        *net.UDPConn // UDP-слушатель трафика (transport=udp) или nil
	dataAddr        string       // фактический публичный адрес трафика
	publicHost      string       // хост для анонса в реестре
	bootstrapPort   int          // встречный порт сети на машине
	minNodes        int          // минимум активных узлов для назначения ролей
	holdsBootstrap  atomic.Bool
	bsMu            sync.Mutex
	bootstrapLis    net.Listener
	seedDomain      string // внешние seed-узлы сети
	seedPort        int
	lastSeedResolve time.Time
	pulledFrom      map[string]bool // адреса, от которых уже загружен реестр
	addrMap         *AddrMap
	balancer        *Balancer
	maxLoad         float64
	transport       string
	initialRole     string
	country         string
	city            string
	pins            *PinStore
	keyRotation     time.Duration
	bridge          *Bridge // WebSocket-мост для браузеров (localhost)

	// UDP hole punching (узлы за NAT):
	punch           *PunchHelper // STUN-клиент (nil для публичных узлов)
	punchedEndpoint atomic.Value // публичный эндпоинт за NAT (string); анонсируется вместо dataAddr
}

func NewUniversalNode(cfg *Config) *UniversalNode {
	if cfg.NodeID == 0 {
		// Случайный ID из crypto/rand: время тут непригодно — два узла,
		// стартовавшие одновременно, получают одинаковый UnixNano.
		b, err := randomBytes(4)
		if err != nil {
			log.Fatalf("[Node] ID generation failed: %v", err)
		}
		cfg.NodeID = binary.BigEndian.Uint32(b)
	}
	identity, err := GenerateNodeIdentity()
	if err != nil {
		log.Fatalf("[Node %d] identity generation failed: %v", cfg.NodeID, err)
	}
	cert, err := LoadOrGenerateCert(cfg.NodeID, cfg.CertFile, cfg.KeyFile)
	if err != nil {
		log.Fatalf("[Node %d] TLS certificate failed: %v", cfg.NodeID, err)
	}
	identity.SetCert(cert)

	// Слушатели: фиксированный адрес из конфига или свободный порт от ОС.
	grpcListen := cfg.GrpcListen
	if grpcListen == "" {
		grpcListen = ":0"
	}
	grpcLis, err := net.Listen("tcp", grpcListen)
	if err != nil {
		log.Fatalf("[Node %d] gRPC listen %s: %v", cfg.NodeID, grpcListen, err)
	}
	dataListen := cfg.Listen
	if dataListen == "" {
		dataListen = ":0"
	}
	var dataConn *net.UDPConn
	var dataLis net.Listener
	if cfg.Transport == "tls" {
		dataLis, err = tls.Listen("tcp", dataListen, &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			log.Fatalf("[Node %d] data listen %s: %v", cfg.NodeID, dataListen, err)
		}
	} else {
		udpAddr, err := net.ResolveUDPAddr("udp", dataListen)
		if err != nil {
			log.Fatalf("[Node %d] data resolve %s: %v", cfg.NodeID, dataListen, err)
		}
		dataConn, err = net.ListenUDP("udp", udpAddr)
		if err != nil {
			log.Fatalf("[Node %d] data listen %s: %v", cfg.NodeID, dataListen, err)
		}
	}

	// Публичный хост: IP этой машины (или явный public_addr).
	publicHost := advertisedHost(cfg.PublicAddr, cfg.Listen)
	grpcAddr := net.JoinHostPort(publicHost, strconv.Itoa(addrPort(grpcLis.Addr().String())))
	var dataPortNum int
	if dataConn != nil {
		dataPortNum = addrPort(dataConn.LocalAddr().String())
	} else {
		dataPortNum = addrPort(dataLis.Addr().String())
	}
	dataAddr := net.JoinHostPort(publicHost, strconv.Itoa(dataPortNum))

	store := NewSessionStore()
	reg := NewRegistry()
	addrMap := NewAddrMap()
	pins := NewPinStore()
	pins.SetBootstrapPort(cfg.BootstrapPort)
	reg.SetPinStore(pins)

	entryMod := NewEntryModule(store, addrMap, pins, cfg.NodeID, identity, cfg.Transport)
	midMod := NewMidModule(store, addrMap, pins, cfg.NodeID, identity, cfg.Transport)
	exitMod := NewExitModule(store, addrMap, pins, cfg.NodeID, identity, cfg.ExitAddr, cfg.Transport,
		cfg.TunnelExit, cfg.TunnelTun, cfg.TunnelCIDR, cfg.TunnelExt)
	// Все UDP-ответы и пересылки идут через слушающий сокет узла (его data-порт).
	if dataConn != nil {
		entryMod.udpReply = dataConn
		midMod.udpReply = dataConn
		exitMod.udpReply = dataConn
	}

	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(&cert)))
	node := &UniversalNode{
		currentRole:   RoleIdle,
		modules:       map[NodeRole]Module{RoleEntry: entryMod, RoleMid: midMod, RoleExit: exitMod},
		sessionStore:  store,
		nodeID:        cfg.NodeID,
		identity:      identity,
		registry:      reg,
		grpcServer:    grpcSrv,
		grpcLis:       grpcLis,
		grpcAddr:      grpcAddr,
		dataListen:    dataListen,
		dataLis:       dataLis,
		dataConn:      dataConn,
		dataAddr:      dataAddr,
		publicHost:    publicHost,
		bootstrapPort: cfg.BootstrapPort,
		minNodes:      minNodesForRoles,
		seedDomain:    cfg.SeedDomain,
		seedPort:      cfg.SeedPort,
		pulledFrom:    make(map[string]bool),
		addrMap:       addrMap,
		maxLoad:       cfg.MaxLoad,
		transport:     cfg.Transport,
		initialRole:   cfg.InitialRole,
		country:       cfg.Country,
		city:          cfg.City,
		pins:          pins,
		keyRotation:   cfg.keyRotation,
	}
	node.discovery = NewDiscovery(node.nodeID, node.dataAddr, node.grpcAddr, node.registry, identity, pins)
	node.bridge = NewBridge(*cfg.BridgePort, cfg.BridgeToken, cfg.ExitCountry, cfg, func() map[string]any {
		node.mu.RLock()
		role := node.currentRole
		node.mu.RUnlock()
		return map[string]any{"node_id": node.nodeID, "role": string(role)}
	})
	directory.RegisterDirectoryServer(grpcSrv, node)
	log.Printf("[Node %d] listening: grpc=%s data=%s (host=%s, bootstrap port=%d, quorum=%d nodes)",
		node.nodeID, node.grpcAddr, node.dataAddr, publicHost, node.bootstrapPort, node.minNodes)
	isNAT := cfg.PublicAddr == "" && unreachableFromInternet(publicHost)
	if isNAT && node.dataConn != nil {
		// UDP hole punching: публичный эндпоинт будет найден через STUN у публичных пиров
		// и анонсирован в реестре вместо приватного адреса (работает для cone NAT).
		node.punch = NewPunchHelper(node.dataConn, node.publicPeerAddr, node.setPunchedEndpoint)
		node.punch.Start()
		log.Printf("[Node %d] за NAT (%s): включён hole punching — публичный эндпоинт будет найден через STUN и анонсирован (cone NAT)", node.nodeID, publicHost)
	} else if isNAT {
		log.Printf("[Node %d] WARNING: анонсирован приватный адрес %s — машина за NAT; hole punching требует UDP-транспорт. Задайте public_addr и пробросьте на роутере порты %d/tcp (gRPC) и %d/udp (данные).",
			node.nodeID, publicHost, node.bootstrapPort, dataPortNum)
	}
	return node
}

func (n *UniversalNode) Start() error {
	// Регистрируем себя с ключами и фактическими адресами
	n.registry.AddOrUpdate(n.selfInfo())
	log.Printf("[Node %d] registered with country=%s, city=%s", n.nodeID, n.country, n.city)

	go n.grpcServer.Serve(n.grpcLis)
	go n.dataLoop()
	go n.bridge.Start()
	// Встречный порт занимаем синхронно до joinLoop: если сети на машине
	// нет, этот узел — основатель и не должен "вступать" через сам себя.
	n.tryBindBootstrap()
	go n.bootstrapLoop()

	// LAN-обнаружение (multicast) — ускоритель, не обязательное звено
	go n.discovery.Start()

	// Gossip: синхронизация реестра между всеми узлами
	n.gossip = NewGossip(n.nodeID, n.registry, n.pins, []string{})

	// Роль: вручную — сразу; иначе ждём кворума min_nodes
	if n.initialRole != "" {
		log.Printf("[Node %d] manually activating role: %s", n.nodeID, n.initialRole)
		n.ActivateRole(NodeRole(n.initialRole))
	} else {
		go n.roleWaitLoop()
	}

	n.balancer = NewBalancer(n.nodeID, n.registry, n.maxLoad, func(role string) error {
		return n.ActivateRole(NodeRole(role))
	})

	go n.heartbeatLoop()
	go n.updateAddrMapLoop()
	go n.announceLoop()
	go n.sessionCleanupLoop()
	go n.joinLoop()
	go n.announcerLoop()
	go n.syncLoop()
	go n.roleGuardLoop()
	go n.rotationLoop(n.keyRotation)
	return nil
}

// ---------- Серверная часть: единый приёмник трафика ----------

// dataLoop — единственный слушатель трафика: читает пакеты и
// диспетчеризует их активному модулю роли. Смена роли не трогает
// сокеты — меняется только обработчик.
func (n *UniversalNode) dataLoop() {
	if n.dataConn != nil {
		buf := make([]byte, 65536)
		for {
			nr, addr, err := n.dataConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			data := make([]byte, nr)
			copy(data, buf[:nr])
			n.dispatchPacket(data, addr)
		}
	}
	if n.dataLis != nil {
		for {
			conn, err := n.dataLis.Accept()
			if err != nil {
				return
			}
			go n.tlsConnLoop(conn)
		}
	}
}

func (n *UniversalNode) tlsConnLoop(conn net.Conn) {
	defer conn.Close()
	buf := make([]byte, 65536)
	for {
		nr, err := conn.Read(buf)
		if err != nil {
			return
		}
		data := make([]byte, nr)
		copy(data, buf[:nr])
		n.dispatchPacket(data, conn.RemoteAddr())
	}
}

func (n *UniversalNode) dispatchPacket(data []byte, src net.Addr) {
	// Служебные punch/STUN-пакеты (магический маркер) — не трафик сети.
	// Пакеты TRN начинаются с Version=0x03 и не могут столкнуться с магией (0x54).
	// У публичных узлов n.punch == nil — вторая проверка коротко замыкается.
	if udpSrc, ok := src.(*net.UDPAddr); ok && n.dataConn != nil {
		if isPunchRequest(data) {
			// Роль STUN-сервера: отвечаем наблюдаемым адресом отправителя.
			_, _ = n.dataConn.WriteToUDP(buildPunchReply(udpSrc), udpSrc)
			return
		}
		if isPunchReply(data) && n.punch != nil {
			n.punch.onReply(data)
			return
		}
	}
	n.mu.RLock()
	mod := n.activeModule
	n.mu.RUnlock()
	if mod == nil {
		return // роль ещё не назначена — пакет никому не нужен
	}
	go func() {
		if err := mod.HandlePacket(data, src); err != nil {
			log.Printf("[%s] packet error: %v", mod.Role(), err)
		}
	}()
}

// ---------- Встречный (bootstrap) порт ----------

// bootstrapLoop — все узлы периодически пытаются занять встречный
// порт сети (рендезвус для новых узлов на этой машине). Первый
// занявший — основатель сети; при его смерти порт автоматически
// перехватывается следующим (атомарно решает ОС).
func (n *UniversalNode) bootstrapLoop() {
	n.tryBindBootstrap()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if n.holdsBootstrap.Load() {
			continue
		}
		n.tryBindBootstrap()
	}
}

func (n *UniversalNode) tryBindBootstrap() {
	lis, err := net.Listen("tcp", ":"+strconv.Itoa(n.bootstrapPort))
	if err != nil {
		return // порт занят другим узлом — он держит рендезвус
	}
	n.bsMu.Lock()
	n.bootstrapLis = lis
	n.bsMu.Unlock()
	n.holdsBootstrap.Store(true)
	log.Printf("[Node %d] acquired bootstrap port %d: local rendezvous for new nodes", n.nodeID, n.bootstrapPort)
	go n.grpcServer.Serve(lis) // gRPC-сервер умеет обслуживать несколько слушателей
}

// ---------- Клиентская часть: вступление в сеть ----------

// joinLoop — подключение к существующим узлам: сначала к встречному
// порту на этой машине, затем (опционально) к внешним seed-узлам.
// Повторяется, пока узел не найдёт сеть или не станет основателем.
func (n *UniversalNode) joinLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		n.joinOnce()
		<-ticker.C
	}
}

func (n *UniversalNode) joinOnce() {
	joined := n.hasOtherActiveNodes()

	// 1) Seed: явная настройка (приоритет — seed-зона может указывать
	// на другую сеть), затем TRN_SEED_DOMAIN, затем встроенные домены
	seeds := []string{}
	if n.seedDomain != "" {
		seeds = append(seeds, n.seedDomain)
	}
	if envSeed := seedDomainFromEnv(); envSeed != "" {
		seeds = append(seeds, envSeed)
	}
	seeds = append(seeds, defaultSeedDomains...)
	if len(seeds) > 0 && (!joined || time.Since(n.lastSeedResolve) > 5*time.Minute) {
		n.lastSeedResolve = time.Now()
		for _, addr := range resolveSeedDomains(seeds, n.seedPort) {
			if n.tryJoinPeer(addr) {
				log.Printf("[Node %d] joined network via seed %s", n.nodeID, addr)
				return
			}
		}
	}

	// 2) Встречный порт на своей машине
	if !joined && !n.holdsBootstrap.Load() {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(n.bootstrapPort))
		if n.tryJoinPeer(addr) {
			log.Printf("[Node %d] joined network via local bootstrap %s", n.nodeID, addr)
		}
	}
}

// tryJoinPeer забирает реестр у пира и анонсирует себя ему.
func (n *UniversalNode) tryJoinPeer(addr string) bool {
	if addr == n.grpcAddr || n.isSelfAddr(addr) {
		return false
	}
	if err := n.pullRegistry(addr); err != nil {
		log.Printf("[Node %d] join pull from %s failed: %v", n.nodeID, addr, err)
		return false
	}
	if err := n.pushRegister(addr); err != nil {
		// Реестр уже получен; анонс повторит announceLoop
		log.Printf("[Node %d] warning: joined via %s but register failed: %v", n.nodeID, addr, err)
	}
	return true
}

func (n *UniversalNode) hasOtherActiveNodes() bool {
	for _, node := range n.registry.GetAllNodes() {
		if node.ID != n.nodeID {
			return true
		}
	}
	return false
}

// isSelfAddr — адрес указывает на сам узел (тот же gRPC-порт на
// loopback/wildcard-хосте или на собственном публичном хосте).
func (n *UniversalNode) isSelfAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	_, myPort, err := net.SplitHostPort(n.grpcAddr)
	if err != nil || port != myPort {
		return false
	}
	if isWildcardHost(host) || host == "127.0.0.1" || host == "::1" {
		return true
	}
	return host == n.publicHost
}

// ---------- Ожидание кворума и назначение ролей ----------

// roleWaitLoop — роли назначаются, когда в сети наберётся minNodes
// активных узлов (включая себя). До этого узел работает как есть:
// слушает, отдаёт реестр, может держать bootstrap-порт, но роль не
// занимает. Если узлов мало — ждёт подключения новых.
func (n *UniversalNode) roleWaitLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	lastLogged := -1
	for range ticker.C {
		n.mu.RLock()
		role := n.currentRole
		n.mu.RUnlock()
		if role != RoleIdle {
			return
		}
		nodes := n.registry.GetAllNodes()
		if len(nodes) >= n.minNodes {
			log.Printf("[Node %d] network reached %d nodes (minimum %d), assigning roles", n.nodeID, len(nodes), n.minNodes)
			n.assignRole()
			return
		}
		if len(nodes) != lastLogged {
			lastLogged = len(nodes)
			log.Printf("[Node %d] waiting for nodes: %d of %d (roles activate when the network is big enough)", n.nodeID, len(nodes), n.minNodes)
		}
	}
}

func (n *UniversalNode) assignRole() {
	nodes := n.registry.GetAllNodes()
	if len(nodes) == 0 {
		log.Printf("[Node %d] no other nodes found, becoming entry", n.nodeID)
		n.ActivateRole(RoleEntry)
		return
	}
	// Сортируем по ID
	sorted := make([]uint32, 0, len(nodes))
	for _, node := range nodes {
		sorted = append(sorted, node.ID)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	// Находим свою позицию
	var myPos int
	for i, id := range sorted {
		if id == n.nodeID {
			myPos = i
			break
		}
	}
	// Распределяем роли: Entry, Mid, Exit, Entry, Mid, Exit...
	roleIdx := myPos % 3
	var role NodeRole
	switch roleIdx {
	case 0:
		role = RoleEntry
	case 1:
		role = RoleMid
	case 2:
		role = RoleExit
	}
	log.Printf("[Node %d] assigned role %s (position %d of %d)", n.nodeID, role, myPos, len(sorted))
	if n.currentRole == role {
		// Роль не меняется — только обновляем реестр (без рестарта)
		n.registry.AddOrUpdate(n.selfInfoLocked(role))
		return
	}
	n.ActivateRole(role)
}

// roleGuardLoop — страховка от «дыр» в ролях: если в сети >= 3 активных
// узлов, но какая-то роль (entry/mid/exit) не занята (узел с ролью упал),
// все узлы детерминированно перераспределяют роли по ID.
func (n *UniversalNode) roleGuardLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		nodes := n.registry.GetAllNodes()
		if len(nodes) < 3 {
			continue
		}
		entries := n.registry.GetNodes(string(RoleEntry), "")
		mids := n.registry.GetNodes(string(RoleMid), "")
		exits := n.registry.GetNodes(string(RoleExit), "")
		if len(entries) > 0 && len(mids) > 0 && len(exits) > 0 {
			continue
		}
		log.Printf("[Node %d] role gap detected (entry=%d mid=%d exit=%d), rebalancing roles", n.nodeID, len(entries), len(mids), len(exits))
		n.assignRole()
	}
}

// ---------- Реестр: собственная запись ----------

// selfInfo — полная подписанная запись о себе для реестра и анонсов.
// ВАЖНО: не вызывать при удержании n.mu (иначе дедлок на RLock).
func (n *UniversalNode) selfInfo() *NodeInfo {
	n.mu.RLock()
	role := n.currentRole
	n.mu.RUnlock()
	return n.selfInfoLocked(role)
}

// selfInfoLocked — сборка записи без захвата замка; вызывать из
// коде, уже работающего под n.mu (например, ActivateRole).
func (n *UniversalNode) selfInfoLocked(role NodeRole) *NodeInfo {
	nodeType := string(RoleIdle)
	if role != RoleIdle {
		nodeType = string(role)
	}
	ts := time.Now().UnixNano()
	edPub, _ := n.identity.EdKeys()
	_, xPub := n.identity.X25519Keys()
	addr := n.dataAddr
	if s, ok := n.punchedEndpoint.Load().(string); ok && s != "" {
		addr = s // публичный эндпоинт за NAT (hole punching)
	}
	info := &NodeInfo{
		ID:        n.nodeID,
		Address:   addr,
		GrpcAddr:  n.grpcAddr,
		PublicKey: edPub,
		X25519Pub: xPub,
		NodeType:  nodeType,
		Active:    true,
		Country:   n.country,
		City:      n.city,
		LastSeen:  time.Now(),
		RegTS:     ts,
		TlsFP:     n.identity.CertFP(),
	}
	info.RegSig, info.RotationSig = n.identity.SignRegistration(n.nodeID, info.Address, info.GrpcAddr, ts)
	return info
}

// publicPeerAddr — публично достижимый адрес пира из реестра (STUN-цель
// для NAT-узла). Возвращает false, если публичных пиров ещё нет.
func (n *UniversalNode) publicPeerAddr() (string, bool) {
	for _, node := range n.registry.GetAllNodes() {
		if node.ID == n.nodeID {
			continue
		}
		host, _, err := net.SplitHostPort(node.Address)
		if err != nil || host == "" {
			continue
		}
		if unreachableFromInternet(host) {
			continue // пир тоже за NAT — как STUN-цель бесполезен
		}
		return node.Address, true
	}
	return "", false
}

// setPunchedEndpoint — анонсировать найденный публичный эндпоинт в реестр
// вместо приватного адреса. Идемпотентно (не переанонсирует без изменения).
func (n *UniversalNode) setPunchedEndpoint(ep string) {
	if s, ok := n.punchedEndpoint.Load().(string); ok && s == ep {
		return
	}
	n.punchedEndpoint.Store(ep)
	n.registry.AddOrUpdate(n.selfInfo())
	log.Printf("[Node %d] NAT: анонсирован публичный эндпоинт %s (hole punching)", n.nodeID, ep)
}

// ---------- Фоновые циклы ----------

func (n *UniversalNode) heartbeatLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		n.registry.AddOrUpdate(n.selfInfo())
	}
}

func (n *UniversalNode) updateAddrMapLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	n.addrMap.SetAll(n.registry.GetAllNodes())
	for range ticker.C {
		n.addrMap.SetAll(n.registry.GetAllNodes())
	}
}

func (n *UniversalNode) sessionCleanupLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		if removed := n.sessionStore.Cleanup(time.Now()); removed > 0 {
			log.Printf("[Node %d] cleaned up %d expired sessions", n.nodeID, removed)
		}
	}
}

// announceLoop периодически анонсирует себя всем узлам из реестра,
// чтобы ключи и роль расходились по реестрам (конфигурация не нужна).
func (n *UniversalNode) announceLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	n.announceOnce()
	for range ticker.C {
		n.announceOnce()
	}
}

func (n *UniversalNode) announceOnce() {
	addrs := make(map[string]struct{})
	for _, node := range n.registry.GetAllNodes() {
		if node.ID != n.nodeID && node.GrpcAddr != "" {
			addrs[node.GrpcAddr] = struct{}{}
		}
	}
	delete(addrs, n.grpcAddr)
	for addr := range addrs {
		if err := n.pushRegister(addr); err != nil {
			log.Printf("[Node %d] announce to %s failed: %v", n.nodeID, addr, err)
		}
	}
}

func (n *UniversalNode) pushRegister(addr string) error {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(ClientTLSConfig(n.pins, addr))))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	info := n.selfInfo()
	resp, err := directory.NewDirectoryClient(conn).RegisterNode(ctx, &directory.RegisterRequest{
		NodeId:         info.ID,
		Address:        info.Address,
		GrpcAddress:    info.GrpcAddr,
		PublicKey:      info.PublicKey,
		X25519Pub:      info.X25519Pub[:],
		Country:        info.Country,
		City:           info.City,
		NodeType:       info.NodeType,
		Signature:      info.RegSig,
		Timestamp:      info.RegTS,
		RotationSig:    info.RotationSig,
		TlsFingerprint: info.TlsFP[:],
	})
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("registration rejected by %s: %s", addr, resp.Message)
	}
	return nil
}

func (n *UniversalNode) pullRegistry(addr string) error {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(ClientTLSConfig(n.pins, addr))))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := directory.NewDirectoryClient(conn).SyncRegistry(ctx, &directory.SyncRequest{NodeId: n.nodeID})
	if err != nil {
		return err
	}
	other := NewRegistry()
	other.SetPinStore(n.pins)
	for _, pb := range resp.Nodes {
		other.AddOrUpdate(FromProto(pb))
	}
	n.registry.Merge(other)
	return nil
}

// announcerLoop — отслеживание роли аннонсера ("первый узел" — точка
// входа сети). Роль вычисляется детерминированно из реестра; при падении
// аннонсера её принимает следующий минимальный ID (failover <= 30с).
func (n *UniversalNode) announcerLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	was := false
	for range ticker.C {
		id, ok := n.registry.AnnouncerID()
		is := ok && id == n.nodeID
		if is == was {
			continue
		}
		was = is
		if is {
			log.Printf("[Node %d] I am the announcer: network entry point is %s", n.nodeID, n.dataAddr)
		} else if ok {
			log.Printf("[Node %d] no longer announcer (now node %d)", n.nodeID, id)
		}
	}
}

// syncLoop — триггерная синхронизация: при появлении в реестре узла,
// от которого мы ещё не загружали реестр, сразу забираем его (ускоряет
// сходимость вместо ожидания следующего цикла gossip).
func (n *UniversalNode) syncLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if len(n.pulledFrom) > 1024 {
			n.pulledFrom = make(map[string]bool)
		}
		for _, node := range n.registry.GetAllNodes() {
			if node.ID == n.nodeID || node.GrpcAddr == "" || n.pulledFrom[node.GrpcAddr] {
				continue
			}
			n.pulledFrom[node.GrpcAddr] = true
			if err := n.pullRegistry(node.GrpcAddr); err != nil {
				log.Printf("[Node %d] sync from new peer %s failed: %v", n.nodeID, node.GrpcAddr, err)
			}
		}
	}
}

// rotationLoop периодически ротирует ключи узла (X25519 + ed25519).
// Новая регистрация подписывается обоими ключами: получатели принимают
// ротацию как легитимную и отклоняют захват ID.
func (n *UniversalNode) rotationLoop(interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		if err := n.identity.Rotate(); err != nil {
			log.Printf("[Node %d] key rotation failed: %v", n.nodeID, err)
			continue
		}
		log.Printf("[Node %d] identity keys rotated (new registration signed by previous key)", n.nodeID)
		n.registry.AddOrUpdate(n.selfInfo())
	}
}

// ---------- gRPC методы ----------

// regTimestampTolerance — допуск расхождения часов при проверке подписи.
const regTimestampTolerance = 5 * time.Minute

func (n *UniversalNode) RegisterNode(ctx context.Context, req *directory.RegisterRequest) (*directory.RegisterResponse, error) {
	var x25519 [32]byte
	copy(x25519[:], req.X25519Pub)

	// Проверка свежести подписи (защита от replay)
	if req.Timestamp == 0 || time.Since(time.Unix(0, req.Timestamp)) > regTimestampTolerance ||
		time.Since(time.Unix(0, req.Timestamp)) < -regTimestampTolerance {
		return &directory.RegisterResponse{Success: false, Message: "stale or missing timestamp"}, nil
	}

	nodeType := req.NodeType
	if nodeType == "" {
		nodeType = "idle" // mergeInfo сохранит известную роль узла
	}
	var tlsFP [32]byte
	copy(tlsFP[:], req.TlsFingerprint)
	info := &NodeInfo{
		ID:          req.NodeId,
		Address:     req.Address,
		GrpcAddr:    req.GrpcAddress,
		PublicKey:   req.PublicKey,
		X25519Pub:   x25519,
		NodeType:    nodeType,
		Active:      true,
		Country:     req.Country,
		City:        req.City,
		LastSeen:    time.Now(),
		RegSig:      req.Signature,
		RegTS:       req.Timestamp,
		TlsFP:       tlsFP,
		RotationSig: req.RotationSig,
	}
	// AddRemote проверяет ed25519-подпись (proof-of-ownership ключа)
	// и отклоняет захват чужого ID активным узлом.
	if !n.registry.AddRemote(info) {
		return &directory.RegisterResponse{Success: false, Message: "registration rejected: bad signature or key collision"}, nil
	}
	return &directory.RegisterResponse{Success: true}, nil
}

func (n *UniversalNode) Heartbeat(ctx context.Context, req *directory.HeartbeatRequest) (*directory.HeartbeatResponse, error) {
	info, ok := n.registry.GetNode(req.NodeId)
	if !ok || len(info.PublicKey) == 0 {
		return &directory.HeartbeatResponse{Success: false}, nil
	}
	if req.Timestamp == 0 || time.Since(time.Unix(0, req.Timestamp)) > regTimestampTolerance ||
		time.Since(time.Unix(0, req.Timestamp)) < -regTimestampTolerance {
		return &directory.HeartbeatResponse{Success: false}, nil
	}
	if !Verify(info.PublicKey, HeartbeatSigData(req.NodeId, req.Load, req.Timestamp), req.Signature) {
		return &directory.HeartbeatResponse{Success: false}, nil
	}
	info.Load = req.Load
	info.LastSeen = time.Now()
	info.Active = true
	n.registry.AddOrUpdate(info)
	return &directory.HeartbeatResponse{Success: true}, nil
}

func (n *UniversalNode) GetNodes(ctx context.Context, req *directory.GetNodesRequest) (*directory.GetNodesResponse, error) {
	nodes := n.registry.GetNodes(req.Role, req.Country)
	pb := make([]*directory.NodeInfo, len(nodes))
	for i, node := range nodes {
		pb[i] = node.ToProto()
	}
	return &directory.GetNodesResponse{Nodes: pb}, nil
}

func (n *UniversalNode) SyncRegistry(ctx context.Context, req *directory.SyncRequest) (*directory.SyncResponse, error) {
	nodes := n.registry.GetAllNodes()
	pb := make([]*directory.NodeInfo, len(nodes))
	for i, node := range nodes {
		pb[i] = node.ToProto()
	}
	return &directory.SyncResponse{Nodes: pb}, nil
}

func (n *UniversalNode) ActivateRole(role NodeRole) error {
	log.Printf("[Node %d] ActivateRole called with role: %s", n.nodeID, role)
	mod, ok := n.modules[role]
	if !ok {
		return errors.New("unknown role")
	}
	n.mu.Lock()
	n.activeModule = mod
	n.currentRole = role
	n.mu.Unlock()

	// Обновляем реестр полной подписанной записью (роль изменена)
	n.registry.AddOrUpdate(n.selfInfo())

	log.Printf("[Node %d] ActivateRole: role %s activated (country=%s)", n.nodeID, role, n.country)
	return nil
}

// Stop останавливает все фоновые циклы, слушатели и gRPC-сервер.
func (n *UniversalNode) Stop() error {
	log.Printf("[Node %d] stopping...", n.nodeID)

	// Останавливаем балансировщик
	if n.balancer != nil {
		n.balancer.Stop()
	}

	// Останавливаем discovery (multicast)
	if n.discovery != nil {
		n.discovery.Stop()
	}

	// Останавливаем gossip
	if n.gossip != nil {
		n.gossip.Stop()
	}

	// Останавливаем bridge
	if n.bridge != nil {
		n.bridge.Stop()
	}

	// Останавливаем punch helper
	if n.punch != nil {
		n.punch.Stop()
	}

	// Закрываем активный модуль роли
	n.mu.Lock()
	if n.activeModule != nil {
		n.activeModule.Stop()
		n.activeModule = nil
	}
	n.mu.Unlock()

	// Останавливаем gRPC-сервер
	if n.grpcServer != nil {
		n.grpcServer.GracefulStop()
	}

	// Закрываем слушатели
	if n.grpcLis != nil {
		n.grpcLis.Close()
	}
	if n.bootstrapLis != nil {
		n.bootstrapLis.Close()
	}
	if n.dataLis != nil {
		n.dataLis.Close()
	}
	if n.dataConn != nil {
		n.dataConn.Close()
	}

	log.Printf("[Node %d] stopped", n.nodeID)
	return nil
}
