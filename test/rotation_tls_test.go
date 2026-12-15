package test

import (
	"bytes"
	"testing"
	"time"
	"trn/internal"
)

// TestKeyRotationSignature проверяет: смена ключей активного узла
// принимается только при подписи новой регистрации СТАРЫМ ключом.
func TestKeyRotationSignature(t *testing.T) {
	edPub1, edPriv1, _ := internal.GenerateEd25519Keypair()
	xPub1, _, _ := internal.GenerateX25519Keypair()
	edPub2, edPriv2, _ := internal.GenerateEd25519Keypair()
	xPub2, _, _ := internal.GenerateX25519Keypair()

	reg := internal.NewRegistry()

	// Узел 7 регистрируется ключом 1
	ts1 := time.Now().UnixNano()
	sig1 := internal.Sign(edPriv1, internal.RegisterSigData(7, "n:1", "n:2", edPub1, xPub1, [32]byte{}, ts1))
	reg.AddRemote(&internal.NodeInfo{
		ID: 7, Address: "n:1", GrpcAddr: "n:2", PublicKey: edPub1, X25519Pub: xPub1,
		NodeType: "mid", Active: true, LastSeen: time.Now(), RegSig: sig1, RegTS: ts1,
	})

	// Ротация: новые ключи, регистрация подписана новым ключом,
	// а СТАРЫЙ ключ подписал те же данные (rotation_sig).
	ts2 := time.Now().UnixNano()
	data := internal.RegisterSigData(7, "n:1", "n:2", edPub2, xPub2, [32]byte{}, ts2)
	regSig := internal.Sign(edPriv2, data)
	rotSig := internal.Sign(edPriv1, data)
	rotated := &internal.NodeInfo{
		ID: 7, Address: "n:1", GrpcAddr: "n:2", PublicKey: edPub2, X25519Pub: xPub2,
		NodeType: "mid", Active: true, LastSeen: time.Now().Add(time.Second),
		RegSig: regSig, RegTS: ts2, RotationSig: rotSig,
	}
	if !reg.AddRemote(rotated) {
		t.Fatal("legit key rotation rejected")
	}
	n, _ := reg.GetNode(7)
	if !bytes.Equal(n.PublicKey, edPub2) {
		t.Fatal("rotated keys not applied")
	}
	if n.NodeType != "mid" {
		t.Fatalf("role lost after rotation: %q", n.NodeType)
	}

	// Захват ID ТРЕТЬИМ ключом без подписи старым — отклоняется
	edPub3, edPriv3, _ := internal.GenerateEd25519Keypair()
	xPub3, _, _ := internal.GenerateX25519Keypair()
	ts3 := time.Now().UnixNano()
	sig3 := internal.Sign(edPriv3, internal.RegisterSigData(7, "n:1", "n:2", edPub3, xPub3, [32]byte{}, ts3))
	noProof := &internal.NodeInfo{
		ID: 7, Address: "n:1", GrpcAddr: "n:2", PublicKey: edPub3, X25519Pub: xPub3,
		Active: true, LastSeen: time.Now().Add(2 * time.Second), RegSig: sig3, RegTS: ts3,
	}
	if reg.AddRemote(noProof) {
		t.Fatal("third-key registration without old-key proof accepted")
	}

	// Подделка rotation_sig чужим (третьим) ключом — отклоняется
	ts4 := time.Now().UnixNano()
	data4 := internal.RegisterSigData(7, "n:1", "n:2", edPub3, xPub3, [32]byte{}, ts4)
	forged := &internal.NodeInfo{
		ID: 7, Address: "n:1", GrpcAddr: "n:2", PublicKey: edPub3, X25519Pub: xPub3,
		Active: true, LastSeen: time.Now().Add(3 * time.Second),
		RegSig:      internal.Sign(edPriv3, data4),
		RegTS:       ts4,
		RotationSig: internal.Sign(edPriv1, data4), // подписано ключом, уже не владеющим узлом 7
	}
	if reg.AddRemote(forged) {
		t.Fatal("forged rotation signature accepted")
	}
}

// TestNodeIdentityRotation проверяет саму ротацию NodeIdentity:
// новые ключи, подпись старым ключом сохраняется.
func TestNodeIdentityRotation(t *testing.T) {
	id, err := internal.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	oldEdPub, oldEdPriv := id.EdKeys()
	_, oldXPub := id.X25519Keys()

	// До ротации rotation_sig отсутствует
	regSig, rotSig := id.SignRegistration(1, "a:1", "a:2", time.Now().UnixNano())
	if len(regSig) == 0 {
		t.Fatal("empty registration signature")
	}
	if len(rotSig) != 0 {
		t.Fatal("rotation signature present before rotation")
	}

	if err := id.Rotate(); err != nil {
		t.Fatal(err)
	}
	newEdPub, _ := id.EdKeys()
	_, newXPub := id.X25519Keys()
	if bytes.Equal(oldEdPub, newEdPub) || oldXPub == newXPub {
		t.Fatal("keys not rotated")
	}

	// После ротации registration подписана новым ключом (regSig)
	// и старым ключом (rotSig) на одних и тех же данных.
	ts := time.Now().UnixNano()
	regSig, rotSig = id.SignRegistration(1, "a:1", "a:2", ts)
	data := internal.RegisterSigData(1, "a:1", "a:2", newEdPub, newXPub, [32]byte{}, ts)
	if !internal.Verify(newEdPub, data, regSig) {
		t.Fatal("registration not signed by current key")
	}
	if len(rotSig) == 0 {
		t.Fatal("rotation signature missing after rotation")
	}
	if !internal.Verify(oldEdPub, data, rotSig) {
		t.Fatal("rotation not signed by previous key")
	}
	_ = oldEdPriv
}

// TestTLSFingerprintAndPinStore проверяет пиннинг TLS-сертификатов.
func TestTLSFingerprintAndPinStore(t *testing.T) {
	cert, err := internal.GenerateSelfSignedCert(42)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Leaf == nil {
		t.Fatal("certificate has no leaf")
	}
	fp := internal.CertFingerprint(cert.Leaf)
	if fp == [32]byte{} {
		t.Fatal("empty fingerprint")
	}

	pins := internal.NewPinStore()

	// TOFU: первый контакт запоминает отпечаток
	if err := pins.VerifyFor("host:1", cert.Leaf); err != nil {
		t.Fatalf("TOFU failed: %v", err)
	}
	// Тот же отпечаток — проходит
	if err := pins.VerifyFor("host:1", cert.Leaf); err != nil {
		t.Fatalf("known fingerprint rejected: %v", err)
	}
	// Другой сертификат с того же адреса — MitM, отклоняется
	other, err := internal.GenerateSelfSignedCert(43)
	if err != nil {
		t.Fatal(err)
	}
	if err := pins.VerifyFor("host:1", other.Leaf); err == nil {
		t.Fatal("fingerprint mismatch accepted (MitM)")
	}
	// Подписанная запись реестра обновляет пин (self-healing после TOFU-mistake)
	pins.Add("host:1", internal.CertFingerprint(other.Leaf))
	if err := pins.VerifyFor("host:1", other.Leaf); err != nil {
		t.Fatalf("registry-updated pin rejected: %v", err)
	}
	if err := pins.VerifyFor("host:1", cert.Leaf); err == nil {
		t.Fatal("stale TOFU pin still accepted after registry update")
	}
}

// TestAEADNonceSafety документирует и проверяет стойкость схемы nonce:
// XChaCha20-Poly1305 использует 24-байтовые (192-битные) случайные nonce;
// коллизии практически исключены, состояние счётчика не требуется.
func TestAEADNonceSafety(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	seen := make(map[string]struct{}, 10000)
	for i := 0; i < 10000; i++ {
		enc, err := internal.EncryptLayer(key, []byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		nonce := enc[:24] // nonce префиксуется к шифртексту
		if len(nonce) != 24 {
			t.Fatalf("unexpected nonce size: %d", len(nonce))
		}
		s := string(nonce)
		if _, dup := seen[s]; dup {
			t.Fatalf("nonce collision after %d iterations", i)
		}
		seen[s] = struct{}{}

		// Round-trip расшифровки
		dec, err := internal.DecryptLayer(key, enc)
		if err != nil {
			t.Fatal(err)
		}
		if string(dec) != "payload" {
			t.Fatal("decrypt mismatch")
		}
	}
}