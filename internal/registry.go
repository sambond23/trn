package internal

import (
	"bytes"
	"crypto/ed25519"
	"log"
	"sync"
	"time"
	"trn/proto/directory"
)

type NodeInfo struct {
	ID        uint32
	Address   string // UDP/TLS адрес для трафика
	GrpcAddr  string // gRPC адрес (gossip, регистрация, bootstrap клиента)
	PublicKey ed25519.PublicKey
	X25519Pub [32]byte
	NodeType  string
	Active    bool
	Country   string
	City      string
	Load      float64
	LastSeen  time.Time
	RegSig    []byte // ed25519-подпись узла своей регистрации
	RegTS     int64  // время подписания регистрации
}

type Registry struct {
	mu    sync.RWMutex
	nodes map[uint32]*NodeInfo
}

func NewRegistry() *Registry {
	return &Registry{nodes: make(map[uint32]*NodeInfo)}
}

// verifyRegistration проверяет ed25519-подпись регистрации.
// Записи-скелеты (без публичного ключа, например из multicast-discovery)
// пропускаются: они не несут ключей и не могут получать трафик.
func verifyRegistration(info *NodeInfo) bool {
	if len(info.PublicKey) == 0 {
		return true
	}
	if len(info.RegSig) == 0 {
		return false
	}
	return Verify(info.PublicKey,
		RegisterSigData(info.ID, info.Address, info.GrpcAddr, info.PublicKey, info.X25519Pub, info.RegTS),
		info.RegSig)
}

// isKeyCollision — попытка захвата identity активного узла:
// свежая запись с тем же ID, но другим публичным ключом.
func isKeyCollision(existing, info *NodeInfo) bool {
	if len(existing.PublicKey) == 0 || len(info.PublicKey) == 0 {
		return false
	}
	if bytes.Equal(existing.PublicKey, info.PublicKey) {
		return false
	}
	return existing.Active && time.Since(existing.LastSeen) <= 30*time.Second
}

// mergeInfo дополняет запись info пустыми полями из existing,
// чтобы частичные обновления (discovery, heartbeat) не затирали
// ключи, роль, адрес и geo-данные полной записи.
func mergeInfo(existing, info *NodeInfo) *NodeInfo {
	if len(info.PublicKey) == 0 {
		info.PublicKey = existing.PublicKey
	}
	if info.X25519Pub == [32]byte{} {
		info.X25519Pub = existing.X25519Pub
	}
	if len(info.RegSig) == 0 {
		info.RegSig = existing.RegSig
	}
	if info.RegTS == 0 {
		info.RegTS = existing.RegTS
	}
	if info.GrpcAddr == "" {
		info.GrpcAddr = existing.GrpcAddr
	}
	if info.Address == "" {
		info.Address = existing.Address
	}
	if info.NodeType == "" || info.NodeType == "idle" {
		info.NodeType = existing.NodeType
	}
	if info.Country == "" {
		info.Country = existing.Country
	}
	if info.City == "" {
		info.City = existing.City
	}
	return info
}

// AddOrUpdate обновляет реестр из доверенного локального источника
// (heartbeat собственного узла, ActivateRole).
func (r *Registry) AddOrUpdate(info *NodeInfo) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mergeNodeLocked(info)
}

// AddRemote принимает запись из недоверенного источника (gRPC-регистрация,
// gossip, discovery): проверяет подпись регистрации и отклоняет попытки
// захвата identity активного узла. Возвращает true, если запись принята.
func (r *Registry) AddRemote(info *NodeInfo) bool {
	if !verifyRegistration(info) {
		log.Printf("[Registry] rejected node %d: bad registration signature", info.ID)
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.nodes[info.ID]; ok && isKeyCollision(existing, info) {
		log.Printf("[Registry] rejected node %d: key collision with active node (possible hijack)", info.ID)
		return false
	}
	r.mergeNodeLocked(info)
	return true
}

// mergeNodeLocked — общая логика слияния (вызывается под мьютексом).
func (r *Registry) mergeNodeLocked(info *NodeInfo) {
	existing, ok := r.nodes[info.ID]
	if !ok {
		r.nodes[info.ID] = info
		return
	}
	// Запись-скелет (без ключа) не может изменять полную запись:
	// иначе анонимный multicast-спам подменял бы адреса известных узлов.
	if len(info.PublicKey) == 0 && len(existing.PublicKey) > 0 {
		return
	}
	if !info.LastSeen.After(existing.LastSeen) {
		// Запись со старым timestamp не выбрасываем, но и свежую
		// известную роль узла терять не даём.
		if (existing.NodeType == "" || existing.NodeType == "idle") &&
			info.NodeType != "" && info.NodeType != "idle" {
			existing.NodeType = info.NodeType
		}
		return
	}
	r.nodes[info.ID] = mergeInfo(existing, info)
}

func (r *Registry) GetNode(id uint32) (*NodeInfo, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n, ok := r.nodes[id]
	return n, ok
}

func (r *Registry) GetNodes(role, country string) []*NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var res []*NodeInfo
	for _, n := range r.nodes {
		if !n.Active || time.Since(n.LastSeen) > 30*time.Second {
			continue
		}
		if role != "" && n.NodeType != role {
			continue
		}
		if country != "" && n.Country != country {
			continue
		}
		res = append(res, n)
	}
	return res
}

func (r *Registry) GetAllNodes() []*NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var res []*NodeInfo
	for _, n := range r.nodes {
		if n.Active && time.Since(n.LastSeen) <= 30*time.Second {
			res = append(res, n)
		}
	}
	return res
}

func (n *NodeInfo) ToProto() *directory.NodeInfo {
	return &directory.NodeInfo{
		Id:          n.ID,
		Address:     n.Address,
		GrpcAddress: n.GrpcAddr,
		PublicKey:   n.PublicKey,
		X25519Pub:   n.X25519Pub[:],
		NodeType:    n.NodeType,
		Active:      n.Active,
		Country:     n.Country,
		City:        n.City,
		Load:        n.Load,
		LastSeen:    n.LastSeen.Unix(),
		RegisterSig: n.RegSig,
		RegisterTs:  n.RegTS,
	}
}

func FromProto(pb *directory.NodeInfo) *NodeInfo {
	var x25519 [32]byte
	copy(x25519[:], pb.X25519Pub)
	return &NodeInfo{
		ID:        pb.Id,
		Address:   pb.Address,
		GrpcAddr:  pb.GrpcAddress,
		PublicKey: pb.PublicKey,
		X25519Pub: x25519,
		NodeType:  pb.NodeType,
		Active:    pb.Active,
		Country:   pb.Country,
		City:      pb.City,
		Load:      pb.Load,
		LastSeen:  time.Unix(pb.LastSeen, 0),
		RegSig:    pb.RegisterSig,
		RegTS:     pb.RegisterTs,
	}
}