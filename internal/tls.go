package internal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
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

// defaultCertPaths — пути файлов персистентного TLS-ключа узла
// (стабильный отпечаток между перезапусками, как host key у SSH).
func defaultCertPaths(nodeID uint32) (string, string) {
	return fmt.Sprintf("trn_tls_%d.crt", nodeID), fmt.Sprintf("trn_tls_%d.key", nodeID)
}

// LoadOrGenerateCert загружает сертификат из certFile/keyFile (если заданы),
// иначе из персистентных файлов trn_tls_<id>.crt/.key, а если их нет —
// генерирует новый и сохраняет на диск.
func LoadOrGenerateCert(nodeID uint32, certFile, keyFile string) (tls.Certificate, error) {
	if certFile != "" && keyFile != "" {
		return tls.LoadX509KeyPair(certFile, keyFile)
	}
	crtPath, keyPath := defaultCertPaths(nodeID)
	if data, err := os.ReadFile(crtPath); err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			cert, err := tls.LoadX509KeyPair(crtPath, keyPath)
			if err == nil {
				return cert, nil
			}
			log.Printf("[TLS] node %d: failed to load %s (%v), regenerating", nodeID, crtPath, err)
		}
	}
	cert, err := GenerateSelfSignedCert(nodeID)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := saveCert(cert, crtPath, keyPath); err != nil {
		log.Printf("[TLS] node %d: warning: cannot persist certificate: %v", nodeID, err)
	} else {
		log.Printf("[TLS] node %d: certificate saved to %s", nodeID, crtPath)
	}
	return cert, nil
}

func saveCert(cert tls.Certificate, crtPath, keyPath string) error {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	ecKey, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("unsupported private key type")
	}
	keyDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(crtPath, certPEM, 0600); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0600)
}

// ---------- PinStore ----------

// PinStore — хранилище отпечатков TLS-сертификатов по адресам (gRPC и трафика).
// Известный отпечаток обязан совпасть (защита от MitM даже при подмене DNS/IP);
// незнакомый адрес запоминается по принципу TOFU, но при получении подписанной
// записи реестра отпечаток перезаписывается доверенным значением.
type PinStore struct {
	mu   sync.RWMutex
	pins map[string][32]byte
}

func NewPinStore() *PinStore {
	return &PinStore{pins: make(map[string][32]byte)}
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
