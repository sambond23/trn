package internal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"sync"
	"time"
)

// GenerateSelfSignedCert создаёт самоподписанный ECDSA P-256 сертификат
// для узла. Сертификаты самоподписанные: идентичность проверяется не цепочкой
// доверия, а отпечатком (PinStore), который распространяется через подписанный
// реестр узлов.
func GenerateSelfSignedCert(nodeID uint32) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	templ := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("trn-node-%d", nodeID)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, templ, templ, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// CertFingerprint — SHA-256 отпечаток DER-сертификата.
func CertFingerprint(cert *x509.Certificate) [32]byte {
	return sha256.Sum256(cert.Raw)
}

// LoadOrGenerateCert загружает сертификат из certFile/keyFile (если заданы —
// фиксированная идентичность для развёртывания), иначе генерирует новый
// в памяти. Порты узла теперь автоматические, поэтому персистентность
// сертификата между перезапусками потеряла смысл: адрес узла меняется
// при каждом старте, а отпечатки пинятся из подписанного реестра.
func LoadOrGenerateCert(nodeID uint32, certFile, keyFile string) (tls.Certificate, error) {
	if certFile != "" && keyFile != "" {
		return tls.LoadX509KeyPair(certFile, keyFile)
	}
	return GenerateSelfSignedCert(nodeID)
}

// ---------- PinStore ----------

// PinStore — хранилище отпечатков TLS-сертификатов по адресам (gRPC и трафика).
// Известный отпечаток обязан совпасть (защита от MitM даже при подмене DNS/IP);
// незнакомый адрес запоминается по принципу TOFU, но при получении подписанной
// записи реестра отпечаток перезаписывается доверенным значением.
//
// Исключение — bootstrap-порт (встречный порт сети): его владелец выборный
// (любой узел может занять его после смерти предыдущего), поэтому для
// адресов на этом порту действует режим TOFU с обновлением отпечатка.
type PinStore struct {
	mu            sync.RWMutex
	pins          map[string][32]byte
	bootstrapPort int
}

func NewPinStore() *PinStore {
	return &PinStore{pins: make(map[string][32]byte)}
}

// SetBootstrapPort включает TOFU-режим для адресов на этом порту.
func (p *PinStore) SetBootstrapPort(port int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bootstrapPort = port
}

func (p *PinStore) Add(addr string, fp [32]byte) {
	if addr == "" || fp == [32]byte{} {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pins[addr] = fp
}

// VerifyFor проверяет сертификат узла с адреса addr.
func (p *PinStore) VerifyFor(addr string, cert *x509.Certificate) error {
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf("certificate for %s is not valid at this time", addr)
	}
	fp := CertFingerprint(cert)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bootstrapPort > 0 && addrPort(addr) == p.bootstrapPort {
		// Встречный порт: владелец выборный, отпечаток обновляется (TOFU)
		p.pins[addr] = fp
		return nil
	}
	if known, ok := p.pins[addr]; ok {
		if known != fp {
			return fmt.Errorf("TLS fingerprint mismatch for %s (possible MitM)", addr)
		}
		return nil
	}
	// TOFU: незнакомый адрес — запоминаем отпечаток
	p.pins[addr] = fp
	return nil
}

// addrPort — номер порта из адреса "host:port" (0, если адрес не разобран).
func addrPort(addr string) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0
	}
	return port
}

// ClientTLSConfig — tls.Config для подключения к узлу с адресом addr:
// проверка цепочки доверия отключена (сертификаты самоподписанные),
// вместо неё верифицируется отпечаток через PinStore.
func ClientTLSConfig(pins *PinStore, addr string) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer did not provide a certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("bad peer certificate: %w", err)
			}
			return pins.VerifyFor(addr, leaf)
		},
	}
}
