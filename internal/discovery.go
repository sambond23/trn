package internal

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"time"
	"trn/proto/directory"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	multicastAddr = "239.0.0.1:9999"
)

type Discovery struct {
	nodeID     uint32
	udpAddr    string // адрес для трафика узла
	grpcAddr   string // gRPC адрес узла
	identity   *NodeIdentity
	registry   *Registry
	pins       *PinStore
	stopCh     chan struct{}
	localPorts []string // порты для проверки localhost
}

func NewDiscovery(nodeID uint32, udpAddr, grpcAddr string, reg *Registry, identity *NodeIdentity, pins *PinStore) *Discovery {
	return &Discovery{
		nodeID:     nodeID,
		udpAddr:    udpAddr,
		grpcAddr:   grpcAddr,
		identity:   identity,
		registry:   reg,
		pins:       pins,
		stopCh:     make(chan struct{}),
		localPorts: []string{":50051", ":50052", ":50053", ":50054", ":50055"},
	}
}

func (d *Discovery) Start() {
	go d.listenMulticast()
	go d.announceMulticast()
	go d.checkLocalhost() // периодическая проверка localhost
}

func (d *Discovery) Stop() {
	close(d.stopCh)
}

// ---------- Multicast ----------
func (d *Discovery) announceMulticast() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			d.sendAnnounce()
		case <-d.stopCh:
			return
		}
	}
}

// sendAnnounce отправляет в multicast: nodeID(4) + udpLen(2) + udpAddr + grpcLen(2) + grpcAddr
func (d *Discovery) sendAnnounce() {
	conn, err := net.Dial("udp", multicastAddr)
	if err != nil {
		return
	}
	defer conn.Close()
	udpBytes := []byte(d.udpAddr)
	grpcBytes := []byte(d.grpcAddr)
	msg := make([]byte, 4+2+len(udpBytes)+2+len(grpcBytes))
	binary.BigEndian.PutUint32(msg[0:4], d.nodeID)
	binary.BigEndian.PutUint16(msg[4:6], uint16(len(udpBytes)))
	copy(msg[6:6+len(udpBytes)], udpBytes)
	off := 6 + len(udpBytes)
	binary.BigEndian.PutUint16(msg[off:off+2], uint16(len(grpcBytes)))
	copy(msg[off+2:], grpcBytes)
	conn.Write(msg)
}

func (d *Discovery) listenMulticast() {
	addr, err := net.ResolveUDPAddr("udp", multicastAddr)
	if err != nil {
		log.Printf("[Discovery] resolve multicast addr error: %v", err)
		return
	}
	conn, err := net.ListenMulticastUDP("udp", nil, addr)
	if err != nil {
		log.Printf("[Discovery] listen multicast error: %v (fallback to localhost)", err)
		// Если multicast не работает, просто выходим — localhost подхватит
		return
	}
	defer conn.Close()
	buf := make([]byte, 1024)
	for {
		select {
		case <-d.stopCh:
			return
		default:
		}
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		nodeID, udpAddr, grpcAddr, ok := parseAnnounce(buf[:n])
		if !ok || nodeID == d.nodeID {
			continue
		}
		d.registry.AddOrUpdate(&NodeInfo{
			ID:       nodeID,
			Address:  udpAddr,
			GrpcAddr: grpcAddr,
			NodeType: "idle",
			Active:   true,
			LastSeen: time.Now(),
		})
		log.Printf("[Discovery] found node %d via multicast (udp=%s, grpc=%s)", nodeID, udpAddr, grpcAddr)
	}
}

func parseAnnounce(msg []byte) (nodeID uint32, udpAddr, grpcAddr string, ok bool) {
	if len(msg) < 8 {
		return 0, "", "", false
	}
	nodeID = binary.BigEndian.Uint32(msg[0:4])
	udpLen := int(binary.BigEndian.Uint16(msg[4:6]))
	if len(msg) < 6+udpLen+2 {
		return 0, "", "", false
	}
	udpAddr = string(msg[6 : 6+udpLen])
	off := 6 + udpLen
	grpcLen := int(binary.BigEndian.Uint16(msg[off : off+2]))
	off += 2
	if len(msg) < off+grpcLen {
		return 0, "", "", false
	}
	grpcAddr = string(msg[off : off+grpcLen])
	return nodeID, udpAddr, grpcAddr, true
}

// ---------- Localhost detection ----------
func (d *Discovery) checkLocalhost() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			d.scanLocalhost()
		case <-d.stopCh:
			return
		}
	}
}

// scanLocalhost ищет соседние узлы на localhost-портах.
// Вместо угадывания ID по порту узел обменивается с соседом полной
// информацией по gRPC: забирает его реестр (pull) и анонсирует себя (push),
// поэтому сосед узнаёт наш ID, ключи и адреса.
func (d *Discovery) scanLocalhost() {
	for _, port := range d.localPorts {
		addr := "127.0.0.1" + port
		if addr == d.grpcAddr {
			continue // это мы сами
		}
		conn, err := net.DialTimeout("tcp", addr, 1*time.Second)
		if err != nil {
			continue
		}
		conn.Close()
		log.Printf("[Discovery] found gRPC endpoint at %s, syncing", addr)
		d.pullRegistry(addr)
		d.pushRegister(addr)
	}
}

func (d *Discovery) grpcCall(addr string, fn func(ctx context.Context, client directory.DirectoryClient) error) error {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(ClientTLSConfig(d.pins, addr))))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return fn(ctx, directory.NewDirectoryClient(conn))
}

func (d *Discovery) pullRegistry(addr string) error {
	return d.grpcCall(addr, func(ctx context.Context, client directory.DirectoryClient) error {
		resp, err := client.SyncRegistry(ctx, &directory.SyncRequest{NodeId: d.nodeID})
		if err != nil {
			return err
		}
		other := NewRegistry()
		other.SetPinStore(d.pins)
		for _, pb := range resp.Nodes {
			other.AddOrUpdate(FromProto(pb))
		}
		d.registry.Merge(other)
		return nil
	})
}

func (d *Discovery) pushRegister(addr string) error {
	ts := time.Now().UnixNano()
	edPub, _ := d.identity.EdKeys()
	_, xPub := d.identity.X25519Keys()
	tlsFP := d.identity.CertFP()
	req := &directory.RegisterRequest{
		NodeId:         d.nodeID,
		Address:        d.udpAddr,
		GrpcAddress:    d.grpcAddr,
		PublicKey:      edPub,
		X25519Pub:      xPub[:],
		Timestamp:      ts,
		TlsFingerprint: tlsFP[:],
	}
	req.Signature, req.RotationSig = d.identity.SignRegistration(req.NodeId, req.Address, req.GrpcAddress, ts)
	return d.grpcCall(addr, func(ctx context.Context, client directory.DirectoryClient) error {
		_, err := client.RegisterNode(ctx, req)
		return err
	})
}