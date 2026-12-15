package internal

import (
	"context"
	"log"
	"math/rand"
	"sync"
	"time"
	"trn/proto/directory"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const maxGossipPeers = 32

type Gossip struct {
	mu       sync.RWMutex
	nodeID   uint32
	registry *Registry
	pins     *PinStore
	peers    []string // gRPC-адреса пиров
	stopCh   chan struct{}
}

func NewGossip(nodeID uint32, reg *Registry, pins *PinStore, bootPeers []string) *Gossip {
	g := &Gossip{
		nodeID:   nodeID,
		registry: reg,
		pins:     pins,
		peers:    bootPeers,
		stopCh:   make(chan struct{}),
	}
	go g.loop()
	return g
}

func (g *Gossip) Stop() { close(g.stopCh) }

func (g *Gossip) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			g.UpdatePeersFromRegistry()
			g.gossipOnce()
		case <-g.stopCh:
			return
		}
	}
}

func (g *Gossip) UpdatePeersFromRegistry() {
	nodes := g.registry.GetAllNodes()
	if len(nodes) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, node := range nodes {
		if node.ID == g.nodeID || node.GrpcAddr == "" {
			continue
		}
		g.addPeerLocked(node.GrpcAddr)
	}
}

func (g *Gossip) addPeerLocked(addr string) {
	for _, p := range g.peers {
		if p == addr {
			return
		}
	}
	g.peers = append(g.peers, addr)
	if len(g.peers) > maxGossipPeers {
		// Оставляем последние (наиболее свежие) пиров
		g.peers = g.peers[len(g.peers)-maxGossipPeers:]
	}
	log.Printf("[Gossip] added peer %s (total: %d)", addr, len(g.peers))
}

func (g *Gossip) gossipOnce() {
	g.mu.RLock()
	peers := make([]string, len(g.peers))
	copy(peers, g.peers)
	g.mu.RUnlock()

	if len(peers) == 0 {
		return
	}
	idx := rand.Intn(len(peers))
	peerAddr := peers[idx]
	conn, err := grpc.NewClient(peerAddr, grpc.WithTransportCredentials(credentials.NewTLS(ClientTLSConfig(g.pins, peerAddr))))
	if err != nil {
		log.Printf("[Gossip] dial %s failed: %v", peerAddr, err)
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := directory.NewDirectoryClient(conn)
	resp, err := client.SyncRegistry(ctx, &directory.SyncRequest{NodeId: g.nodeID})
	if err != nil {
		log.Printf("[Gossip] sync with %s failed: %v", peerAddr, err)
		return
	}
	other := NewRegistry()
	for _, pb := range resp.Nodes {
		other.AddOrUpdate(FromProto(pb))
	}
	g.registry.Merge(other)
	log.Printf("[Gossip] merged from %s, registry size: %d", peerAddr, len(g.registry.GetAllNodes()))
}

func (g *Gossip) AddPeer(addr string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.addPeerLocked(addr)
}

// Merge сливает чужой реестр в свой. Каждая запись проходит проверку
// подписи регистрации (AddRemote): gossip не может вносить записи
// с невалидной подписью или захватом чужого ID.
func (r *Registry) Merge(other *Registry) {
	other.mu.RLock()
	nodes := make([]*NodeInfo, 0, len(other.nodes))
	for _, info := range other.nodes {
		nodes = append(nodes, info)
	}
	other.mu.RUnlock()
	for _, info := range nodes {
		r.AddRemote(info)
	}
}
