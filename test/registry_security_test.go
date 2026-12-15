package test

import (
	"bytes"
	"testing"
	"time"
	"trn/internal"
)

func TestRegisterSignatureRequired(t *testing.T) {
	edPub, edPriv, err := internal.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, xPub, err := internal.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	reg := internal.NewRegistry()
	ts := time.Now().UnixNano()
	sig := internal.Sign(edPriv, internal.RegisterSigData(7, "1.2.3.4:4433", "1.2.3.4:50051", edPub, xPub, [32]byte{}, ts))

	// Валидная подписанная регистрация принимается
	good := &internal.NodeInfo{
		ID: 7, Address: "1.2.3.4:4433", GrpcAddr: "1.2.3.4:50051",
		PublicKey: edPub, X25519Pub: xPub, NodeType: "entry", Active: true,
		LastSeen: time.Now(), RegSig: sig, RegTS: ts,
	}
	if !reg.AddRemote(good) {
		t.Fatal("valid signed registration rejected")
	}
	if n, ok := reg.GetNode(7); !ok || n.NodeType != "entry" {
		t.Fatal("node not stored correctly")
	}

	// Подделка адреса при той же подписи — отклоняется
	tampered := &internal.NodeInfo{
		ID: 8, Address: "9.9.9.9:4433", GrpcAddr: "1.2.3.4:50051",
		PublicKey: edPub, X25519Pub: xPub, NodeType: "exit", Active: true,
		LastSeen: time.Now().Add(time.Second), RegSig: sig, RegTS: ts,
	}
	if reg.AddRemote(tampered) {
		t.Fatal("tampered registration accepted")
	}

	// Регистрация без подписи — отклоняется
	unsigned := &internal.NodeInfo{
		ID: 9, Address: "5.6.7.8:4433", GrpcAddr: "5.6.7.8:50051",
		PublicKey: edPub, X25519Pub: xPub, Active: true, LastSeen: time.Now(),
	}
	if reg.AddRemote(unsigned) {
		t.Fatal("unsigned registration accepted")
	}
}

func TestKeyCollisionRejected(t *testing.T) {
	edPub1, edPriv1, _ := internal.GenerateEd25519Keypair()
	xPub1, _, _ := internal.GenerateX25519Keypair()
	edPub2, edPriv2, _ := internal.GenerateEd25519Keypair()
	xPub2, _, _ := internal.GenerateX25519Keypair()

	reg := internal.NewRegistry()

	// Узел 42 активен с ключом 1
	ts1 := time.Now().UnixNano()
	sig1 := internal.Sign(edPriv1, internal.RegisterSigData(42, "a:1", "a:2", edPub1, xPub1, [32]byte{}, ts1))
	reg.AddRemote(&internal.NodeInfo{
		ID: 42, Address: "a:1", GrpcAddr: "a:2", PublicKey: edPub1, X25519Pub: xPub1,
		NodeType: "exit", Active: true, LastSeen: time.Now(), RegSig: sig1, RegTS: ts1,
	})

	// Атакующий пытается захватить ID 42 своим ключом 2
	ts2 := time.Now().UnixNano()
	sig2 := internal.Sign(edPriv2, internal.RegisterSigData(42, "evil:1", "evil:2", edPub2, xPub2, [32]byte{}, ts2))
	attacker := &internal.NodeInfo{
		ID: 42, Address: "evil:1", GrpcAddr: "evil:2", PublicKey: edPub2, X25519Pub: xPub2,
		NodeType: "exit", Active: true, LastSeen: time.Now().Add(time.Second), RegSig: sig2, RegTS: ts2,
	}
	if reg.AddRemote(attacker) {
		t.Fatal("key collision (hijack attempt) accepted")
	}
	n, _ := reg.GetNode(42)
	if !bytes.Equal(n.PublicKey, edPub1) {
		t.Fatal("original node key was replaced")
	}

	// После устаревания записи (LastSeen > 30s) смена ключа допустима (рестарт узла)
	old, _ := reg.GetNode(42)
	old.LastSeen = time.Now().Add(-time.Hour)
	if !reg.AddRemote(attacker) {
		t.Fatal("key rotation after staleness rejected")
	}
}

func TestSkeletonEntriesCannotHijackAddress(t *testing.T) {
	edPub, edPriv, _ := internal.GenerateEd25519Keypair()
	xPub, _, _ := internal.GenerateX25519Keypair()
	reg := internal.NewRegistry()

	ts := time.Now().UnixNano()
	sig := internal.Sign(edPriv, internal.RegisterSigData(42, "real:1", "real:2", edPub, xPub, [32]byte{}, ts))
	reg.AddRemote(&internal.NodeInfo{
		ID: 42, Address: "real:1", GrpcAddr: "real:2", PublicKey: edPub, X25519Pub: xPub,
		NodeType: "entry", Active: true, LastSeen: time.Now(), RegSig: sig, RegTS: ts,
	})

	// Атакующий слалит multicast-анонс с тем же ID, но своим адресом
	reg.AddOrUpdate(&internal.NodeInfo{
		ID: 42, Address: "evil:1", GrpcAddr: "evil:2", Active: true, LastSeen: time.Now().Add(time.Second),
	})
	n, _ := reg.GetNode(42)
	if n.Address != "real:1" {
		t.Fatalf("address hijacked by skeleton entry: %s", n.Address)
	}
	if !bytes.Equal(n.PublicKey, edPub) {
		t.Fatal("public key lost after skeleton merge")
	}
}
