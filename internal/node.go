package internal

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"sync"
	"time"
	"trn/proto/directory"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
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
	transport string
	certFile  string
	keyFile   string
	conn      net.Conn
	listener  net.Listener
	handler   func(pkt *Packet, src net.Addr) error
}

func (b *baseModule) start(addr string) error {
	if b.transport == "tls" {
		cert, err := tls.LoadX509KeyPair(b.certFile, b.keyFile)
		if err != nil {
			return err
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
func (b *baseModule) dialAndWrite(addr string, data []byte) error {
	var conn net.Conn
	var err error
	if b.transport == "tls" {
		// MVP: сертификаты самоподписанные, проверка отключена.
		conn, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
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
	sec, err := SharedSecret(b.identity.X25519Priv, init.ClientXPub)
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

// ---------- EntryModule ----------
type EntryModule struct {
	baseModule
}

func NewEntryModule(store *SessionStore, addrMap *AddrMap, nodeID uint32, identity *NodeIdentity, transport, certFile, keyFile string) *EntryModule {
	e := &EntryModule{baseModule: baseModule{
		role:      RoleEntry,
		nodeID:    nodeID,
		identity:  identity,
		store:     store,
		addrMap:   addrMap,
		transport: transport,
		certFile:  certFile,
		keyFile:   keyFile,
	}}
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

func NewMidModule(store *SessionStore, addrMap *AddrMap, nodeID uint32, identity *NodeIdentity, transport, certFile, keyFile string) *MidModule {
	m := &MidModule{baseModule: baseModule{
		role:      RoleMid,
		nodeID:    nodeID,
		identity:  identity,
		store:     store,
		addrMap:   addrMap,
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

func NewExitModule(store *SessionStore, addrMap *AddrMap, nodeID uint32, identity *NodeIdentity, targetAddr, transport, certFile, keyFile string) *ExitModule {
	x := &ExitModule{
		baseModule: baseModule{
			role:      RoleExit,
			nodeID:    nodeID,
			identity:  identity,
			store:     store,
			addrMap:   addrMap,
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
	ack.Signature = Sign(x.identity.EdPriv, ack.SigData())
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
	if x.frags[pkt.SessionID] == nil {
		x.frags[pkt.SessionID] = make(map[byte]map[byte][]byte)
	}
	group := pkt.FragmentID / FragTotal
	index := pkt.FragmentID % FragTotal
	g := x.frags[pkt.SessionID]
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
		log.Printf("[Exit] target address is not configured, dropping %d bytes", len(data))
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
	resp := buf[:n]

	// Ответ шифруется ключом exit-слоя: расшифрует только клиент,
	// entry/mid пересылают его вслепую.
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
	log.Printf("[Exit] response (%d bytes) sent back to client", n)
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
	peers        []string // gRPC-адреса из конфигурации
	addrMap      *AddrMap
	balancer     *Balancer
	maxLoad      float64
	transport    string
	certFile     string
	keyFile      string
	initialRole  string
	country      string
	city         string
}

func NewUniversalNode(cfg *Config) *UniversalNode {
	if cfg.NodeID == 0 {
		cfg.NodeID = uint32(time.Now().UnixNano() & 0xFFFFFFFF)
	}
	identity, err := GenerateNodeIdentity()
	if err != nil {
		log.Fatalf("[Node %d] identity generation failed: %v", cfg.NodeID, err)
	}
	store := NewSessionStore()
	reg := NewRegistry()
	addrMap := NewAddrMap()

	entryMod := NewEntryModule(store, addrMap, cfg.NodeID, identity, cfg.Transport, cfg.CertFile, cfg.KeyFile)
	midMod := NewMidModule(store, addrMap, cfg.NodeID, identity, cfg.Transport, cfg.CertFile, cfg.KeyFile)
	exitMod := NewExitModule(store, addrMap, cfg.NodeID, identity, cfg.ExitAddr, cfg.Transport, cfg.CertFile, cfg.KeyFile)

	grpcSrv := grpc.NewServer()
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
		peers:        cfg.Peers,
		addrMap:      addrMap,
		maxLoad:      cfg.MaxLoad,
		transport:    cfg.Transport,
		certFile:     cfg.CertFile,
		keyFile:      cfg.KeyFile,
		initialRole:  cfg.InitialRole,
		country:      cfg.Country,
		city:         cfg.City,
	}
	node.discovery = NewDiscovery(node.nodeID, node.udpPort, node.grpcAddr, node.registry, identity)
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
	n.gossip = NewGossip(n.nodeID, n.registry, []string{})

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
	go n.bootstrapPeers()
	return nil
}

// selfInfo — полная запись о себе для реестра и анонсов.
func (n *UniversalNode) selfInfo() *NodeInfo {
	n.mu.RLock()
	role := n.currentRole
	n.mu.RUnlock()
	nodeType := string(RoleIdle)
	if role != RoleIdle {
		nodeType = string(role)
	}
	return &NodeInfo{
		ID:        n.nodeID,
		Address:   n.udpPort,
		GrpcAddr:  n.grpcAddr,
		PublicKey: n.identity.EdPub,
		X25519Pub: n.identity.X25519Pub,
		NodeType:  nodeType,
		Active:    true,
		Country:   n.country,
		City:      n.city,
		LastSeen:  time.Now(),
	}
}

// bootstrapPeers — начальная синхронизация с узлами из конфигурации.
func (n *UniversalNode) bootstrapPeers() {
	for len(n.peers) > 0 {
		for _, addr := range n.peers {
			if addr == n.grpcAddr {
				continue
			}
			if err := n.pushRegister(addr); err != nil {
				log.Printf("[Node %d] bootstrap register to %s failed: %v", n.nodeID, addr, err)
			}
			if err := n.pullRegistry(addr); err != nil {
				log.Printf("[Node %d] bootstrap sync from %s failed: %v", n.nodeID, addr, err)
			}
		}
		time.Sleep(10 * time.Second)
	}
}

// announceLoop периодически анонсирует себя всем известным узлам,
// чтобы ключи и роль расходились по реестрам.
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
	for _, addr := range n.peers {
		addrs[addr] = struct{}{}
	}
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
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	info := n.selfInfo()
	_, err = directory.NewDirectoryClient(conn).RegisterNode(ctx, &directory.RegisterRequest{
		NodeId:      info.ID,
		Address:     info.Address,
		GrpcAddress: info.GrpcAddr,
		PublicKey:   info.PublicKey,
		X25519Pub:   info.X25519Pub[:],
		Country:     info.Country,
		City:        info.City,
		NodeType:    info.NodeType,
	})
	return err
}

func (n *UniversalNode) pullRegistry(addr string) error {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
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
	for _, pb := range resp.Nodes {
		other.AddOrUpdate(FromProto(pb))
	}
	n.registry.Merge(other)
	return nil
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
	n.ActivateRole(role)
}

func (n *UniversalNode) heartbeatLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		info, _ := n.registry.GetNode(n.nodeID)
		if info == nil {
			info = &NodeInfo{ID: n.nodeID}
		}
		info.NodeType = string(n.currentRole)
		info.Active = true
		info.LastSeen = time.Now()
		info.Load = 0.5
		info.Country = n.country
		info.City = n.city
		n.registry.AddOrUpdate(info)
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

// gRPC методы
func (n *UniversalNode) RegisterNode(ctx context.Context, req *directory.RegisterRequest) (*directory.RegisterResponse, error) {
	var x25519 [32]byte
	copy(x25519[:], req.X25519Pub)
	nodeType := req.NodeType
	if nodeType == "" {
		nodeType = "idle" // mergeInfo в AddOrUpdate сохранит известную роль узла
	}
	n.registry.AddOrUpdate(&NodeInfo{
		ID:        req.NodeId,
		Address:   req.Address,
		GrpcAddr:  req.GrpcAddress,
		PublicKey: req.PublicKey,
		X25519Pub: x25519,
		NodeType:  nodeType,
		Active:    true,
		Country:   req.Country,
		City:      req.City,
		LastSeen:  time.Now(),
	})
	return &directory.RegisterResponse{Success: true}, nil
}

func (n *UniversalNode) Heartbeat(ctx context.Context, req *directory.HeartbeatRequest) (*directory.HeartbeatResponse, error) {
	if info, ok := n.registry.GetNode(req.NodeId); ok {
		info.Load = req.Load
		info.LastSeen = time.Now()
		info.Active = true
		n.registry.AddOrUpdate(info)
	}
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

	// Обновляем реестр, сохраняя все поля
	existing, _ := n.registry.GetNode(n.nodeID)
	if existing == nil {
		existing = &NodeInfo{ID: n.nodeID}
	}
	existing.NodeType = string(role)
	existing.Active = true
	existing.LastSeen = time.Now()
	existing.Country = n.country
	existing.City = n.city
	existing.Address = n.udpPort
	n.registry.AddOrUpdate(existing)

	log.Printf("[Node %d] ActivateRole: role %s activated, registry updated (country=%s)", n.nodeID, role, existing.Country)
	return nil
}