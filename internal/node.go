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
	"sync"
	"time"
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

// ---------- Module interface ----------
type Module interface {
	Start(addr string) error
	Stop()
	HandlePacket(data []byte, clientAddr net.Addr) error
}

// ---------- AddrMap ----------

// AddrMap — потокобезопасное соответствие ID узла -> UDP адрес.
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

// ---------- baseModule ----------

// baseModule — общая реализация приёма пакетов (UDP/TLS) и пересылки
// для всех ролей. Отдельная роль добавляет только логику обработки.
type baseModule struct {
	role      NodeRole
	nodeID    uint32
	identity  *NodeIdentity
	store     *SessionStore
	addrMap   *AddrMap
	pins      *PinStore
	transport string
	certFile  string
	keyFile   string
	conn      net.Conn
	listener  net.Listener
	handler   func(pkt *Packet, src net.Addr) error
}

func (b *baseModule) start(addr string) error {
	if b.transport == "tls" {
		// Сертификат: из конфигурации или идентичность узла
		// (самоподписанный, с персистентным отпечатком).
		var cert tls.Certificate
		var err error
		if b.certFile != "" && b.keyFile != "" {
			cert, err = tls.LoadX509KeyPair(b.certFile, b.keyFile)
		} else {
			if b.identity == nil {
				return errors.New("tls transport requires node identity certificate")
			}
			cert, _ = b.identity.CertInfo()
			if cert.Leaf == nil {
				return errors.New("node identity has no TLS certificate")
			}
		}
		config := &tls.Config{Certificates: []tls.Certificate{cert}}
		listener, err := tls.Listen("tcp", addr, config)
		if err != nil {
			return err
		}
		b.listener = listener
		go b.acceptTLS()
		return nil
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	b.conn = conn
	go b.listenUDP()
	return nil
}

func (b *baseModule) stop() {
	if b.conn != nil {
		b.conn.Close()
	}
	if b.listener != nil {
		b.listener.Close()
	}
}

func (b *baseModule) listenUDP() {
	buf := make([]byte, 65536)
	for {
		n, addr, err := b.conn.(*net.UDPConn).ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		pkt, err := UnmarshalPacket(data)
		if err != nil {
			log.Printf("[%s] bad packet from %s: %v", b.role, addr, err)
			continue
		}
		go func() {
			if err := b.handler(pkt, addr); err != nil {
				log.Printf("[%s] packet error: %v", b.role, err)
			}
		}()
	}
}

func (b *baseModule) acceptTLS() {
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			return
		}
		go b.handleTLS(conn)
	}
}

func (b *baseModule) handleTLS(conn net.Conn) {
	defer conn.Close()
	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		pkt, err := UnmarshalPacket(buf[:n])
		if err != nil {
			log.Printf("[%s] bad packet from %s: %v", b.role, conn.RemoteAddr(), err)
			continue
		}
		if err := b.handler(pkt, conn.RemoteAddr()); err != nil {
			log.Printf("[%s] packet error: %v", b.role, err)
		}
	}
}

// dialAndWrite отправляет данные на адрес с учётом настроенного транспорта.
// TLS-соединения проверяют отпечаток сертификата узла по PinStore.
func (b *baseModule) dialAndWrite(addr string, data []byte) error {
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
func (b *baseModule) processInit(pkt *Packet, init *HandshakeInit) (*HandshakeInit, error) {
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
// (HandshakeAck или FragmentResponse): ретранслирует их по маршруту
// назад, а на позиции 0 (Entry) доставляет клиенту.
func (b *baseModule) handleBackward(pkt *Packet) error {
	pos := int(pkt.HopIndex)
	if pos == 0 {
		sess, err := b.store.Get(pkt.SessionID)
		if err != nil {
			return err
		}
		if sess.ClientAddr == "" {
			return errors.New("client address unknown")
		}
		log.Printf("[%s] delivering packet to client at %s", b.role, sess.ClientAddr)
		return b.dialAndWrite(sess.ClientAddr, pkt.Marshal())
	}
	return b.forwardPacket(pos-1, pkt, pkt.Payload, pkt.Flags)
}

// forwardPacket пересылает пакет на позицию nextPos маршрута,
// выставляя HopIndex = nextPos (позиция следующего держателя).
func (b *baseModule) forwardPacket(nextPos int, pkt *Packet, payload []byte, flags Flags) error {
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
	baseModule
	handshakeLimiter *rateLimiter
}

func NewEntryModule(store *SessionStore, addrMap *AddrMap, pins *PinStore, nodeID uint32, identity *NodeIdentity, transport, certFile, keyFile string) *EntryModule {
	e := &EntryModule{
		baseModule: baseModule{
			role:      RoleEntry,
			nodeID:    nodeID,
			identity:  identity,
			store:     store,
			addrMap:   addrMap,
			pins:      pins,
			transport: transport,
			certFile:  certFile,
			keyFile:   keyFile,
		},
		// Не более 10 handshake-попыток в 10 секунд с одного источника
		handshakeLimiter: newRateLimiter(10, 10*time.Second),
	}
	e.handler = e.processPkt
	return e
}

func (e *EntryModule) Start(addr string) error { return e.start(addr) }
func (e *EntryModule) Stop()                   { e.stop() }

func (e *EntryModule) HandlePacket(data []byte, src net.Addr) error {
	pkt, err := UnmarshalPacket(data)
	if err != nil {
		return err
	}
	return e.processPkt(pkt, src)
}

func (e *EntryModule) processPkt(pkt *Packet, src net.Addr) error {
	log.Printf("[Entry] received packet from %s, flags=%d, sid=%d", src, pkt.Flags, pkt.SessionID)
	switch {
	case isHandshakeInit(pkt):
		return e.handleHandshake(pkt, src)
	case pkt.Flags&FlagReturn != 0:
		return e.handleBackward(pkt)
	default:
		return e.handleData(pkt)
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

func (e *EntryModule) handleData(pkt *Packet) error {
	if pkt.HopIndex != 0 {
		return errors.New("not entry hop")
	}
	sess, err := e.store.Get(pkt.SessionID)
	if err != nil {
		return err
	}
	plain, err := DecryptLayer(sess.Keys[0], pkt.Payload)
	if err != nil {
		return err
	}
	return e.forwardPacket(1, pkt, plain, pkt.Flags)
}

// ---------- MidModule ----------
type MidModule struct {
	baseModule
}

func NewMidModule(store *SessionStore, addrMap *AddrMap, pins *PinStore, nodeID uint32, identity *NodeIdentity, transport, certFile, keyFile string) *MidModule {
	m := &MidModule{baseModule: baseModule{
		role:      RoleMid,
		nodeID:    nodeID,
		identity:  identity,
		store:     store,
		addrMap:   addrMap,
		pins:      pins,
		transport: transport,
		certFile:  certFile,
		keyFile:   keyFile,
	}}
	m.handler = m.processPkt
	return m
}

func (m *MidModule) Start(addr string) error { return m.start(addr) }
func (m *MidModule) Stop()                   { m.stop() }

func (m *MidModule) HandlePacket(data []byte, src net.Addr) error {
	pkt, err := UnmarshalPacket(data)
	if err != nil {
		return err
	}
	return m.processPkt(pkt, src)
}

func (m *MidModule) processPkt(pkt *Packet, src net.Addr) error {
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
	baseModule
	targetAddr string
	fragsMu    sync.Mutex
	frags      map[uint32]map[byte]map[byte][]byte // sid -> группа -> индекс -> данные
}

func NewExitModule(store *SessionStore, addrMap *AddrMap, pins *PinStore, nodeID uint32, identity *NodeIdentity, targetAddr, transport, certFile, keyFile string) *ExitModule {
	x := &ExitModule{
		baseModule: baseModule{
			role:      RoleExit,
			nodeID:    nodeID,
			identity:  identity,
			store:     store,
			addrMap:   addrMap,
			pins:      pins,
			transport: transport,
			certFile:  certFile,
			keyFile:   keyFile,
		},
		targetAddr: targetAddr,
		frags:      make(map[uint32]map[byte]map[byte][]byte),
	}
	x.handler = x.processPkt
	return x
}

func (x *ExitModule) Start(addr string) error { return x.start(addr) }
func (x *ExitModule) Stop()                   { x.stop() }

func (x *ExitModule) HandlePacket(data []byte, src net.Addr) error {
	pkt, err := UnmarshalPacket(data)
	if err != nil {
		return err
	}
	return x.processPkt(pkt, src)
}

func (x *ExitModule) processPkt(pkt *Packet, src net.Addr) error {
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
type UniversalNode struct {
	directory.UnimplementedDirectoryServer
	mu           sync.RWMutex
	currentRole  NodeRole
	modules      map[NodeRole]Module
	activeModule Module
	sessionStore *SessionStore
	nodeID       uint32
	identity     *NodeIdentity
	registry     *Registry
	gossip       *Gossip
	discovery    *Discovery
	grpcServer   *grpc.Server
	grpcAddr     string
	udpPort      string
	publicAddr   string          // адрес для анонса в реестре (может отличаться от bind)
	grpcPublic   string          // gRPC-адрес для анонса в реестре
	seedDomain   string          // домен seed-узлов сети
	seedPort     int             // gRPC-порт seed-узлов
	pulledFrom   map[string]bool // адреса, от которых уже загружен реестр
	addrMap      *AddrMap
	balancer     *Balancer
	maxLoad      float64
	transport    string
	certFile     string
	keyFile      string
	initialRole  string
	country      string
	city         string
	pins         *PinStore
	keyRotation  time.Duration // период ротации ключей узла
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
	// TLS-сертификат узла: из конфига или персистентный автосгенерированный.
	// Отпечаток входит в подпись регистрации и пиннится-peers.
	cert, err := LoadOrGenerateCert(cfg.NodeID, cfg.CertFile, cfg.KeyFile)
	if err != nil {
		log.Fatalf("[Node %d] TLS certificate failed: %v", cfg.NodeID, err)
	}
	identity.SetCert(cert)

	store := NewSessionStore()
	reg := NewRegistry()
	addrMap := NewAddrMap()
	pins := NewPinStore()
	reg.SetPinStore(pins)

	entryMod := NewEntryModule(store, addrMap, pins, cfg.NodeID, identity, cfg.Transport, cfg.CertFile, cfg.KeyFile)
	midMod := NewMidModule(store, addrMap, pins, cfg.NodeID, identity, cfg.Transport, cfg.CertFile, cfg.KeyFile)
	exitMod := NewExitModule(store, addrMap, pins, cfg.NodeID, identity, cfg.ExitAddr, cfg.Transport, cfg.CertFile, cfg.KeyFile)

	// gRPC с TLS: метаданные реестра шифруются, идентичность пинится
	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(&cert)))
	node := &UniversalNode{
		currentRole:  RoleIdle,
		modules:      map[NodeRole]Module{RoleEntry: entryMod, RoleMid: midMod, RoleExit: exitMod},
		sessionStore: store,
		nodeID:       cfg.NodeID,
		identity:     identity,
		registry:     reg,
		grpcServer:   grpcSrv,
		grpcAddr:     cfg.GrpcListen,
		udpPort:      cfg.Listen,
		publicAddr:   cfg.PublicAddr,
		grpcPublic:   cfg.grpcPublicAddr,
		seedDomain:   cfg.SeedDomain,
		seedPort:     cfg.SeedPort,
		pulledFrom:   make(map[string]bool),
		addrMap:      addrMap,
		maxLoad:      cfg.MaxLoad,
		transport:    cfg.Transport,
		certFile:     cfg.CertFile,
		keyFile:      cfg.KeyFile,
		initialRole:  cfg.InitialRole,
		country:      cfg.Country,
		city:         cfg.City,
		pins:         pins,
		keyRotation:  cfg.keyRotation,
	}
	node.discovery = NewDiscovery(node.nodeID, node.publicAddr, node.grpcPublic, node.registry, identity, pins)
	directory.RegisterDirectoryServer(grpcSrv, node)
	return node
}

func (n *UniversalNode) Start() error {
	// Регистрируем себя с ключами и обоими адресами
	n.registry.AddOrUpdate(n.selfInfo())
	log.Printf("[Node %d] registered with country=%s, city=%s", n.nodeID, n.country, n.city)

	go func() {
		lis, err := net.Listen("tcp", n.grpcAddr)
		if err != nil {
			log.Fatalf("[Node %d] gRPC listen: %v", n.nodeID, err)
		}
		log.Printf("[Node %d] gRPC on %s", n.nodeID, n.grpcAddr)
		n.grpcServer.Serve(lis)
	}()

	// Запускаем discovery (multicast + localhost)
	go n.discovery.Start()

	// Запускаем gossip
	n.gossip = NewGossip(n.nodeID, n.registry, n.pins, []string{})

	// Активируем роль (если вручную задана) или ждём автоназначения
	if n.initialRole != "" {
		log.Printf("[Node %d] manually activating role: %s", n.nodeID, n.initialRole)
		n.ActivateRole(NodeRole(n.initialRole))
	} else {
		// Ждём 15 секунд, чтобы узлы обнаружили друг друга, затем назначаем роль
		go func() {
			time.Sleep(15 * time.Second)
			n.assignRole()
		}()
	}

	n.balancer = NewBalancer(n.nodeID, n.registry, n.maxLoad, func(role string) error {
		return n.ActivateRole(NodeRole(role))
	})

	go n.heartbeatLoop()
	go n.updateAddrMapLoop()
	go n.announceLoop()
	go n.sessionCleanupLoop()
	go n.seedJoinLoop()
	go n.announcerLoop()
	go n.syncLoop()
	go n.roleGuardLoop()
	go n.rotationLoop(n.keyRotation)
	return nil
}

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
	info := &NodeInfo{
		ID:        n.nodeID,
		Address:   n.publicAddr,
		GrpcAddr:  n.grpcPublic,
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

// seedJoinLoop — вступление в сеть через DNS seed: узел с нулевым
// конфигом резолвит seed-домен, забирает реестр и анонсирует себя.
// Далее сеть живёт на gossip/announce и seed не требуется; цикл
// переподключается, если узел остался единственный (все пиров пропали).
func (n *UniversalNode) seedJoinLoop() {
	if n.seedDomain == "" {
		log.Printf("[Node %d] seed_domain not set: joining via LAN multicast only", n.nodeID)
		return
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	lastResolve := time.Time{}
	for {
		n.seedJoinOnce(&lastResolve)
		<-ticker.C
	}
}

func (n *UniversalNode) seedJoinOnce(lastResolve *time.Time) {
	// Уже в сети и кеш адресов свежий — seed не нужен
	if n.hasOtherActiveNodes() && time.Since(*lastResolve) < 5*time.Minute {
		return
	}
	addrs, err := ResolveSeedAddrs(n.seedDomain, n.seedPort)
	if err != nil {
		log.Printf("[Node %d] seed resolve %q failed: %v", n.nodeID, n.seedDomain, err)
		return
	}
	*lastResolve = time.Now()
	for _, addr := range addrs {
		if addr == n.grpcAddr || addr == n.grpcPublic || n.isSelfAddr(addr) {
			continue // это мы сами
		}
		if err := n.pullRegistry(addr); err != nil {
			log.Printf("[Node %d] seed pull from %s failed: %v", n.nodeID, addr, err)
			continue
		}
		if err := n.pushRegister(addr); err != nil {
			log.Printf("[Node %d] seed register to %s failed: %v", n.nodeID, addr, err)
		}
		log.Printf("[Node %d] joined network via seed %s", n.nodeID, addr)
	}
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
	return host == hostPart(n.publicAddr)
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
			log.Printf("[Node %d] I am the announcer: network entry point is %s", n.nodeID, n.publicAddr)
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
		// Роль не меняется — только обновляем реестр (без рестарта модуля)
		n.registry.AddOrUpdate(n.selfInfoLocked(role))
		return
	}
	n.ActivateRole(role)
}

// roleGuardLoop — страховка от «дыр» в ролях: если в сети >= 3 активных
// узлов, но какая-то роль (entry/mid/exit) не занята (например, носитель
// роли упал), все узлы детерминированно перераспределяют роли по ID.
// Все узлы вычисляют одну и ту же карту — согласование без консенсуса.
// При < 3 узлах перестроение невозможно в принципе (нужны все три роли)
// и не выполняется, чтобы не дёргать узлы.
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

// regTimestampTolerance — допуск расхождения часов при проверке подписи.
const regTimestampTolerance = 5 * time.Minute

// gRPC методы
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
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.activeModule != nil {
		n.activeModule.Stop()
	}
	mod, ok := n.modules[role]
	if !ok {
		return errors.New("unknown role")
	}
	if err := mod.Start(n.udpPort); err != nil {
		return err
	}
	n.activeModule = mod
	n.currentRole = role

	// Обновляем реестр полной подписанной записью (роль изменена).
	// Замок уже удерживается: используем selfInfoLocked без RLock.
	n.registry.AddOrUpdate(n.selfInfoLocked(role))

	log.Printf("[Node %d] ActivateRole: role %s activated, registry updated (country=%s)", n.nodeID, role, n.country)
	return nil
}
