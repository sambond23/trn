package test

import (
	"bytes"
	"testing"
	"trn/internal"
)

// TestHandshakeMessages проверяет сериализацию HandshakeInit/HandshakeAck
// и симметричность X25519: бандл, упакованный узлом на shared(узел.priv,
// клиент.pub), распаковывается клиентом на shared(клиент.priv, узел.pub).
func TestHandshakeMessages(t *testing.T) {
	// Ключи клиента и трёх узлов
	clientXPriv, clientXPub, err := internal.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	clientEdPub, clientEdPriv, err := internal.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	var nodes [3][2][32]byte
	for i := range nodes {
		priv, pub, err := internal.GenerateX25519Keypair()
		if err != nil {
			t.Fatal(err)
		}
		nodes[i][0], nodes[i][1] = priv, pub
	}

	route := []uint32{101, 102, 103}
	routeBytes := make([]byte, 12)
	for i, id := range route {
		routeBytes[i*4] = byte(id >> 24)
		routeBytes[i*4+1] = byte(id >> 16)
		routeBytes[i*4+2] = byte(id >> 8)
		routeBytes[i*4+3] = byte(id)
	}

	init := &internal.HandshakeInit{
		SessionID:   0xDEADBEEF,
		TotalHops:   3,
		ExitNodeID:  103,
		ClientXPub:  clientXPub,
		ClientEdPub: clientEdPub,
		Timestamp:   1234567890,
		RouteVector: routeBytes,
	}
	init.Signature = internal.Sign(clientEdPriv, init.SigData())
	if !internal.Verify(clientEdPub, init.SigData(), init.Signature) {
		t.Fatal("signature verification failed")
	}

	// Каждый узел пакует свой ключ
	for i := range nodes {
		sessionKey := bytes.Repeat([]byte{byte(i + 1)}, 32)
		sec, err := internal.SharedSecret(nodes[i][0], clientXPub)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := internal.EncryptLayer(sec[:], sessionKey)
		if err != nil {
			t.Fatal(err)
		}
		init.Bundles = append(init.Bundles, internal.KeyBundle{NodeID: route[i], Blob: blob})
	}

	// Round-trip
	parsed, err := internal.UnmarshalHandshakeInit(init.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.SessionID != init.SessionID || parsed.ExitNodeID != init.ExitNodeID {
		t.Fatal("init header mismatch")
	}
	if !bytes.Equal(parsed.RouteVector, routeBytes) {
		t.Fatal("route vector mismatch")
	}
	if len(parsed.Bundles) != 3 {
		t.Fatalf("expected 3 bundles, got %d", len(parsed.Bundles))
	}

	// Клиент распаковывает все бандлы
	for i, b := range parsed.Bundles {
		sec, err := internal.SharedSecret(clientXPriv, nodes[i][1])
		if err != nil {
			t.Fatal(err)
		}
		key, err := internal.DecryptLayer(sec[:], b.Blob)
		if err != nil {
			t.Fatalf("bundle %d unwrap failed: %v", i, err)
		}
		if !bytes.Equal(key, bytes.Repeat([]byte{byte(i + 1)}, 32)) {
			t.Fatalf("bundle %d key mismatch", i)
		}
	}

	// ACK round-trip
	ack := &internal.HandshakeAck{SessionID: init.SessionID, Bundles: parsed.Bundles}
	ack.Signature = internal.Sign(clientEdPriv, ack.SigData())
	parsedAck, err := internal.UnmarshalHandshakeAck(ack.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if parsedAck.SessionID != ack.SessionID || len(parsedAck.Bundles) != 3 {
		t.Fatal("ack mismatch")
	}
	if !internal.Verify(clientEdPub, parsedAck.SigData(), parsedAck.Signature) {
		t.Fatal("ack signature verification failed")
	}
}