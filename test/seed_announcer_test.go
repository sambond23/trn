package test

import (
	"testing"
	"time"
	"trn/internal"
)

type stubResolver struct {
	addrs []string
	err   error
}

func (s stubResolver) Resolve(domain string, port int) ([]string, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.addrs, nil
}

// TestSeedResolver проверяет подменяемый резолвер seed-адресов.
func TestSeedResolver(t *testing.T) {
	defer internal.ResetSeedResolver()

	// Stub-резолвер
	internal.SetSeedResolver(stubResolver{addrs: []string{"10.0.0.1:50051", "10.0.0.2:50051"}})
	addrs, err := internal.ResolveSeedAddrs("seed.example", 50051)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 2 {
		t.Fatalf("expected 2 addresses, got %d", len(addrs))
	}

	// Ошибка резолвера проходит наверх
	internal.SetSeedResolver(stubResolver{err: errStub})
	if _, err := internal.ResolveSeedAddrs("seed.example", 50051); err == nil {
		t.Fatal("resolver error not propagated")
	}

	// Реальный DNS-резолвер: localhost резолвится всегда
	internal.ResetSeedResolver()
	addrs, err = internal.ResolveSeedAddrs("localhost", 5051)
	if err != nil {
		t.Skipf("localhost resolution unavailable: %v", err)
	}
	if len(addrs) == 0 {
		t.Fatal("no addresses for localhost")
	}
	for _, a := range addrs {
		if a == "" {
			t.Fatal("empty address")
		}
	}

	// Пустой домен — ошибка у DNS-резолвера
	internal.ResetSeedResolver()
	if _, err := internal.ResolveSeedAddrs("", 50051); err == nil {
		t.Fatal("empty domain accepted")
	}
}

// TestDirectSeedAddresses проверяет seed в виде списка "host:port"
// (локальная разработка без DNS).
func TestDirectSeedAddresses(t *testing.T) {
	internal.ResetSeedResolver()

	// Список адресов
	addrs, err := internal.ResolveSeedAddrs("10.0.0.1:50051, 10.0.0.2:50052", 50051)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 2 || addrs[0] != "10.0.0.1:50051" || addrs[1] != "10.0.0.2:50052" {
		t.Fatalf("unexpected addresses: %v", addrs)
	}

	// Дубликаты схлопываются
	addrs, err = internal.ResolveSeedAddrs("10.0.0.1:50051,10.0.0.1:50051", 50051)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("duplicates not collapsed: %v", addrs)
	}

	// Неверный формат
	if _, err := internal.ResolveSeedAddrs("10.0.0.1:notaport", 50051); err == nil {
		t.Fatal("invalid port accepted")
	}
	if _, err := internal.ResolveSeedAddrs(",,", 50051); err == nil {
		t.Fatal("empty address list accepted")
	}

	// Голый IP без порта резолвится как "адрес" и получает seed_port
	addrs, err = internal.ResolveSeedAddrs("10.0.0.9", 5099)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("expected 1 address, got %v", addrs)
	}
}

var errStub = stubError("stub")

type stubError string

func (e stubError) Error() string { return string(e) }

// TestPinStoreBootstrapTofu: встречный (bootstrap) порт — владелец
// выборный (перехватывается после смерти предыдущего), поэтому для
// адресов на этом порту отпечаток обновляется (TOFU), а обычные
// адреса остаются строгими.
func TestPinStoreBootstrapTofu(t *testing.T) {
	cert1, err := internal.GenerateSelfSignedCert(1)
	if err != nil {
		t.Fatal(err)
	}
	cert2, err := internal.GenerateSelfSignedCert(2)
	if err != nil {
		t.Fatal(err)
	}

	pins := internal.NewPinStore()
	pins.SetBootstrapPort(50051)

	bootstrap := "127.0.0.1:50051"
	if err := pins.VerifyFor(bootstrap, cert1.Leaf); err != nil {
		t.Fatalf("first bootstrap contact failed: %v", err)
	}
	// Смена владельца bootstrap-порта (другой сертификат) — принимается
	if err := pins.VerifyFor(bootstrap, cert2.Leaf); err != nil {
		t.Fatalf("bootstrap handover rejected: %v", err)
	}

	// Обычный адрес остаётся строгим
	peer := "10.0.0.5:41234"
	if err := pins.VerifyFor(peer, cert1.Leaf); err != nil {
		t.Fatalf("first peer contact failed: %v", err)
	}
	if err := pins.VerifyFor(peer, cert2.Leaf); err == nil {
		t.Fatal("fingerprint mismatch on strict address accepted (MitM)")
	}
}

// TestAnnouncerElection проверяет детерминированный выбор аннонсера:
// минимальный ID среди активных; устаревшие записи исключаются.
func TestAnnouncerElection(t *testing.T) {
	reg := internal.NewRegistry()

	// Пустой реестр — аннонсера нет
	if _, ok := reg.AnnouncerID(); ok {
		t.Fatal("empty registry has announcer")
	}

	now := time.Now()
	reg.AddOrUpdate(&internal.NodeInfo{ID: 500, Active: true, LastSeen: now})
	reg.AddOrUpdate(&internal.NodeInfo{ID: 100, Active: true, LastSeen: now})
	reg.AddOrUpdate(&internal.NodeInfo{ID: 300, Active: true, LastSeen: now})

	id, ok := reg.AnnouncerID()
	if !ok || id != 100 {
		t.Fatalf("expected announcer 100, got %d (ok=%v)", id, ok)
	}
	node, ok := reg.AnnouncerNode()
	if !ok || node.ID != 100 {
		t.Fatal("announcer node mismatch")
	}

	// Аннонер "упал": запись устарела → роль переходит следующему
	n, _ := reg.GetNode(100)
	n.LastSeen = now.Add(-31 * time.Second)
	id, ok = reg.AnnouncerID()
	if !ok || id != 300 {
		t.Fatalf("expected failover to 300, got %d (ok=%v)", id, ok)
	}

	// Все записи устарели — аннонсера нет
	for _, nid := range []uint32{300, 500} {
		n, _ := reg.GetNode(nid)
		n.LastSeen = now.Add(-time.Minute)
	}
	if _, ok := reg.AnnouncerID(); ok {
		t.Fatal("stale-only registry has announcer")
	}
}

// TestAnnouncerDeterminism — все узлы с одинаковым реестром вычисляют
// одного и того же аннонсера (основа absence консенсуса).
func TestAnnouncerDeterminism(t *testing.T) {
	ids := []uint32{77, 12, 400, 8}
	regA := internal.NewRegistry()
	regB := internal.NewRegistry()
	now := time.Now()
	for _, id := range ids {
		info := &internal.NodeInfo{ID: id, Active: true, LastSeen: now}
		regA.AddOrUpdate(info)
	}
	// regB получает те же записи в обратном порядке (порядок вставки не важен)
	for i := len(ids) - 1; i >= 0; i-- {
		regB.AddOrUpdate(&internal.NodeInfo{ID: ids[i], Active: true, LastSeen: now})
	}
	idA, _ := regA.AnnouncerID()
	idB, _ := regB.AnnouncerID()
	if idA != idB || idA != 8 {
		t.Fatalf("announcers differ: %d vs %d (expected 8)", idA, idB)
	}
}