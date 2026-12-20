package internal

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// ---------- Packet ----------
const (
	Version = 0x03
	MaxHops = 64

	// SessionTTL — время жизни сессии и сессионных ключей на узлах.
	SessionTTL = 1 * time.Hour
)

type Flags byte

const (
	FlagFragment  Flags = 1 << 0
	FlagLast      Flags = 1 << 1
	FlagHandshake Flags = 1 << 2 // HandshakeInit / HandshakeAck
	FlagReturn    Flags = 1 << 3 // обратный путь: ответ целевого сервера к клиенту
	FlagStream    Flags = 1 << 4 // мультиплексированные стримы (туннель): payload = StreamMsg
	FlagTunnel    Flags = 1 << 5 // IP-in-TRN туннель: payload = tunnel.Packet (целый IP-пакет)
)

// Параметры фрагментации: данные режутся на FragTotal частей,
// восстановить их можно по любым FragThreshold частей.
const (
	FragTotal     byte = 3
	FragThreshold byte = 2
)

type Packet struct {
	Version        byte
	HopIndex       byte
	TotalHops      byte
	Flags          Flags
	SessionID      uint32
	RouteVector    []byte // uint32 IDs, length = TotalHops*4
	FragmentID     byte
	TotalFragments byte
	PayloadLen     uint16
	Payload        []byte
}

func (p *Packet) Marshal() []byte {
	headerLen := 16
	routeLen := int(p.TotalHops) * 4
	buf := make([]byte, headerLen+routeLen+len(p.Payload))
	buf[0] = p.Version
	buf[1] = p.HopIndex
	buf[2] = p.TotalHops
	buf[3] = byte(p.Flags)
	binary.BigEndian.PutUint32(buf[4:8], p.SessionID)
	buf[8] = p.FragmentID
	buf[9] = p.TotalFragments
	binary.BigEndian.PutUint16(buf[10:12], p.PayloadLen)
	copy(buf[16:16+routeLen], p.RouteVector)
	copy(buf[16+routeLen:], p.Payload)
	return buf
}

func UnmarshalPacket(data []byte) (*Packet, error) {
	if len(data) < 16 {
		return nil, io.ErrShortBuffer
	}
	p := &Packet{
		Version:        data[0],
		HopIndex:       data[1],
		TotalHops:      data[2],
		Flags:          Flags(data[3]),
		SessionID:      binary.BigEndian.Uint32(data[4:8]),
		FragmentID:     data[8],
		TotalFragments: data[9],
		PayloadLen:     binary.BigEndian.Uint16(data[10:12]),
	}
	if p.Version != Version {
		return nil, errors.New("unsupported packet version")
	}
	routeLen := int(p.TotalHops) * 4
	if len(data) < 16+routeLen+int(p.PayloadLen) {
		return nil, io.ErrShortBuffer
	}
	p.RouteVector = data[16 : 16+routeLen]
	p.Payload = data[16+routeLen : 16+routeLen+int(p.PayloadLen)]
	return p, nil
}

// RouteID возвращает ID узла с позицией pos в маршруте пакета.
func RouteID(routeVector []byte, pos int) (uint32, bool) {
	if pos < 0 || (pos+1)*4 > len(routeVector) {
		return 0, false
	}
	return binary.BigEndian.Uint32(routeVector[pos*4 : pos*4+4]), true
}

// RoutePosition ищет позицию узла id в векторе маршрута (-1, если узла нет).
func RoutePosition(routeVector []byte, id uint32) int {
	for off := 0; off+4 <= len(routeVector); off += 4 {
		if binary.BigEndian.Uint32(routeVector[off:off+4]) == id {
			return off / 4
		}
	}
	return -1
}

func (p *Packet) GetCurrentNodeID() uint32 {
	id, _ := RouteID(p.RouteVector, int(p.HopIndex))
	return id
}

func (p *Packet) NextHopID() (uint32, bool) {
	return RouteID(p.RouteVector, int(p.HopIndex)+1)
}

// ---------- Node identity ----------

// NodeIdentity — ключи узла. Публичные части передаются в реестре,
// приватные используются для handshake и подписей. Потокобезопасен:
// ключи могут ротироваться на лету (Rotate), читатели берут снимок
// через аксессоры под RLock.
type NodeIdentity struct {
	mu         sync.RWMutex
	X25519Priv [32]byte
	X25519Pub  [32]byte
	EdPriv     ed25519.PrivateKey
	EdPub      ed25519.PublicKey
	prevEd     ed25519.PrivateKey // предыдущий ed25519-ключ (для подписи ротации)
	cert       tls.Certificate    // TLS-сертификат узла (стабилен между ротациями)
	certFP     [32]byte           // его SHA-256 отпечаток
}

func GenerateNodeIdentity() (*NodeIdentity, error) {
	xPriv, xPub, err := GenerateX25519Keypair()
	if err != nil {
		return nil, err
	}
	edPub, edPriv, err := GenerateEd25519Keypair()
	if err != nil {
		return nil, err
	}
	return &NodeIdentity{X25519Priv: xPriv, X25519Pub: xPub, EdPriv: edPriv, EdPub: edPub}, nil
}

// SetCert привязывает TLS-сертификат к идентичности узла.
func (id *NodeIdentity) SetCert(cert tls.Certificate) {
	id.mu.Lock()
	defer id.mu.Unlock()
	id.cert = cert
	if cert.Leaf != nil {
		id.certFP = CertFingerprint(cert.Leaf)
	}
}

func (id *NodeIdentity) X25519Keys() ([32]byte, [32]byte) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.X25519Priv, id.X25519Pub
}

func (id *NodeIdentity) X25519PubKey() [32]byte {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.X25519Pub
}

func (id *NodeIdentity) EdKeys() (ed25519.PublicKey, ed25519.PrivateKey) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.EdPub, id.EdPriv
}

func (id *NodeIdentity) CertFP() [32]byte {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.certFP
}

// CertInfo возвращает TLS-сертификат узла и его отпечаток.
func (id *NodeIdentity) CertInfo() (tls.Certificate, [32]byte) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.cert, id.certFP
}

// Rotate генерирует новую пару ключей X25519+ed25519. Предыдущий ed25519-ключ
// сохраняется для подписи новой регистрации (rotation_sig): получатели
// могут отличить легитимную ротацию от захвата чужого ID.
func (id *NodeIdentity) Rotate() error {
	id.mu.Lock()
	defer id.mu.Unlock()
	xPriv, xPub, err := GenerateX25519Keypair()
	if err != nil {
		return err
	}
	edPub, edPriv, err := GenerateEd25519Keypair()
	if err != nil {
		return err
	}
	id.prevEd = id.EdPriv
	id.EdPriv, id.EdPub = edPriv, edPub
	id.X25519Priv, id.X25519Pub = xPriv, xPub
	return nil
}

// SignRegistration подписывает данные регистрации текущим ключом (regSig)
// и, если была ротация, прежним ключом (rotSig).
func (id *NodeIdentity) SignRegistration(nodeID uint32, address, grpcAddr string, ts int64) ([]byte, []byte) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	data := RegisterSigData(nodeID, address, grpcAddr, id.EdPub, id.X25519Pub, id.certFP, ts)
	regSig := Sign(id.EdPriv, data)
	var rotSig []byte
	if id.prevEd != nil {
		rotSig = Sign(id.prevEd, data)
	}
	return regSig, rotSig
}

// ---------- Crypto ----------

// GenerateX25519Keypair генерирует корректный ключ X25519 через crypto/ecdh.
func GenerateX25519Keypair() (priv, pub [32]byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return priv, pub, err
	}
	copy(priv[:], k.Bytes())
	copy(pub[:], k.PublicKey().Bytes())
	return priv, pub, nil
}

// SharedSecret — X25519 Диффи-Хеллман через curve25519.X25519:
// в отличие от curve25519.ScalarMult корректно клипует скаляр и
// защищён от атак на малые подгруппы.
func SharedSecret(priv, pub [32]byte) ([32]byte, error) {
	var out [32]byte
	secret, err := curve25519.X25519(priv[:], pub[:])
	if err != nil {
		return out, err
	}
	copy(out[:], secret)
	return out, nil
}

// EncryptLayer шифрует данные XChaCha20-Poly1305 со случайным 24-байтовым
// (192-битным) nonce. Это осознанный выбор вместо счётчикного nonce из
// 12-байтового ChaCha20-Poly1305: для 192-битных nonce вероятность коллизии
// пренебрежимо мала (~2^-96 при 2^64 сообщениях на ключ), поэтому
// состояние счётчика не нужно, а ошибка в его поддержке была бы фатальна
// (повтор nonce под ключом ломает аутентичность AEAD полностью).
func EncryptLayer(key []byte, data []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := aead.Seal(nil, nonce, data, nil)
	return append(nonce, ciphertext...), nil
}

func DecryptLayer(key []byte, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonceSize := aead.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, io.ErrShortBuffer
	}
	nonce, data := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return aead.Open(nil, nonce, data, nil)
}

// GenerateEd25519Keypair возвращает (public, private, error).
func GenerateEd25519Keypair() (pub ed25519.PublicKey, priv ed25519.PrivateKey, err error) {
	return ed25519.GenerateKey(rand.Reader)
}

func Sign(priv ed25519.PrivateKey, data []byte) []byte {
	return ed25519.Sign(priv, data)
}

func Verify(pub ed25519.PublicKey, data, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, data, sig)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// RegisterSigData — каноничные данные регистрации узла. Узел подписывает
// их своим ed25519-ключом, получатели проверяют владение ключом
// (proof-of-ownership) при каждой принятой записи реестра.
// Отпечаток TLS-сертификата входит в подпись: пиннинг нельзя подменить,
// подменив только gossip-запись.
func RegisterSigData(nodeID uint32, address, grpcAddr string, edPub ed25519.PublicKey, x25519Pub [32]byte, tlsFP [32]byte, ts int64) []byte {
	buf := make([]byte, 0, 4+len(address)+1+len(grpcAddr)+1+32+32+32+8)
	buf = binary.BigEndian.AppendUint32(buf, nodeID)
	buf = append(buf, address...)
	buf = append(buf, 0)
	buf = append(buf, grpcAddr...)
	buf = append(buf, 0)
	buf = append(buf, edPub...)
	buf = append(buf, x25519Pub[:]...)
	buf = append(buf, tlsFP[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(ts))
	return buf
}

// HeartbeatSigData — каноничные данные heartbeat-запроса.
func HeartbeatSigData(nodeID uint32, load float64, ts int64) []byte {
	buf := make([]byte, 0, 4+8+8)
	buf = binary.BigEndian.AppendUint32(buf, nodeID)
	buf = binary.BigEndian.AppendUint64(buf, math.Float64bits(load))
	buf = binary.BigEndian.AppendUint64(buf, uint64(ts))
	return buf
}

// ---------- Shamir (GF(251)) ----------
// Простое поле GF(251): 251 — простое число, помещающееся в byte (0..250).
// GF(257) не годится: значение 256 переполняется в byte и портит данные.
const prime = 251

func randInt(max int) int {
	if max <= 0 {
		return 0
	}
	b := make([]byte, 1)
	for {
		if _, err := rand.Read(b); err == nil {
			v := int(b[0])
			if v < max {
				return v
			}
		}
	}
}

func splitData(data []byte, n, k byte) ([][]byte, error) {
	if n < 2 || k < 2 || k > n {
		return nil, errors.New("invalid n or k")
	}
	parts := make([][]byte, n)
	for i := range parts {
		parts[i] = make([]byte, len(data))
	}

	for idx, b := range data {
		coeff := make([]int, k)
		coeff[0] = int(b)
		for i := 1; i < int(k); i++ {
			coeff[i] = randInt(prime)
		}
		for x := byte(1); x <= n; x++ {
			val := 0
			for i := 0; i < int(k); i++ {
				pow := 1
				for j := 0; j < i; j++ {
					pow = (pow * int(x)) % prime
				}
				val = (val + coeff[i]*pow) % prime
			}
			parts[x-1][idx] = byte(val)
		}
	}
	return parts, nil
}

// combineDataWithX — интерполяция Лагранжа по точкам (xs[i], parts[i][idx]).
// Критично: x-координаты частей должны соответствовать тем, под которыми
// они вычислялись при splitData, иначе результат будет неверным.
func combineDataWithX(parts [][]byte, xs []int) ([]byte, error) {
	k := len(parts)
	if k < 2 {
		return nil, errors.New("need at least 2 parts")
	}
	dataLen := len(parts[0])
	for i := 1; i < len(parts); i++ {
		if len(parts[i]) != dataLen {
			return nil, errors.New("parts length mismatch")
		}
	}
	result := make([]byte, dataLen)

	for idx := 0; idx < dataLen; idx++ {
		ys := make([]int, k)
		for i := 0; i < k; i++ {
			ys[i] = int(parts[i][idx])
		}
		secret := 0
		for i := 0; i < k; i++ {
			num := 1
			den := 1
			for j := 0; j < k; j++ {
				if i == j {
					continue
				}
				num = (num * (0 - xs[j])) % prime
				den = (den * (xs[i] - xs[j])) % prime
			}
			invDen := modInverse(den, prime)
			term := (ys[i] * num % prime) * invDen % prime
			secret = (secret + term) % prime
		}
		if secret < 0 {
			secret += prime
		}
		result[idx] = byte(secret)
	}
	return result, nil
}

func combineData(parts [][]byte) ([]byte, error) {
	xs := make([]int, len(parts))
	for i := range xs {
		xs[i] = i + 1
	}
	return combineDataWithX(parts, xs)
}

func modInverse(a, m int) int {
	if a < 0 {
		a = a%m + m
	}
	t, newt := 0, 1
	r, newr := m, a
	for newr != 0 {
		q := r / newr
		t, newt = newt, t-q*newt
		r, newr = newr, r-q*newr
	}
	if r > 1 {
		return 0
	}
	if t < 0 {
		t += m
	}
	return t
}

// ---------- Экспортируемые обёртки для фрагментации ----------

func SplitData(data []byte, n, k byte) ([][]byte, error) {
	return splitData(data, n, k)
}

// CombineData восстанавливает данные из всех частей, вычисленных для x = 1..n.
func CombineData(parts [][]byte) ([]byte, error) {
	return combineData(parts)
}

// CombineFragments восстанавливает данные из частей с известными
// позиционными индексами: часть с индексом i вычислена для x = i+1.
// Достижимо по любым k частям из n (k >= степень многочлена + 1).
func CombineFragments(parts [][]byte, indices []byte) ([]byte, error) {
	if len(parts) != len(indices) {
		return nil, errors.New("parts/indices length mismatch")
	}
	xs := make([]int, len(indices))
	for i, id := range indices {
		xs[i] = int(id) + 1
	}
	return combineDataWithX(parts, xs)
}

// ---------- Handshake ----------

type Session struct {
	ID         uint32
	Keys       [][]byte // сессионный ключ каждого хопа; узел хранит только свой
	RouteNodes []uint32
	ClientAddr string // адрес клиента (заполняется Entry-узлом)
	Expires    time.Time
}

// KeyBundle — сессионный ключ узла, упакованный на Shamir-ключом
// X25519(узел.priv, клиент.pub). Расшифровать может только данный узел
// и клиент (он знает свою приватную часть).
type KeyBundle struct {
	NodeID uint32
	Blob   []byte
}

type HandshakeInit struct {
	SessionID   uint32
	TotalHops   byte
	ExitNodeID  uint32
	ClientXPub  [32]byte
	ClientEdPub ed25519.PublicKey
	Timestamp   int64
	Signature   []byte // Sign(clientEdPriv, SigData())
	RouteVector []byte
	Bundles     []KeyBundle
}

// SigData — каноничные данные для подписи HandshakeInit.
func (h *HandshakeInit) SigData() []byte {
	buf := make([]byte, 0, 4+8+32+len(h.RouteVector))
	buf = binary.BigEndian.AppendUint32(buf, h.SessionID)
	buf = binary.BigEndian.AppendUint64(buf, uint64(h.Timestamp))
	buf = append(buf, h.ClientXPub[:]...)
	buf = append(buf, h.RouteVector...)
	return buf
}

type HandshakeAck struct {
	SessionID uint32
	Bundles   []KeyBundle
	Signature []byte // Sign(exitEdPriv, SigData())
}

// SigData — каноничные данные для подписи HandshakeAck.
func (h *HandshakeAck) SigData() []byte {
	buf := make([]byte, 0, 4+64)
	buf = binary.BigEndian.AppendUint32(buf, h.SessionID)
	for _, b := range h.Bundles {
		buf = binary.BigEndian.AppendUint32(buf, b.NodeID)
		buf = append(buf, b.Blob...)
	}
	return buf
}

func appendBundle(buf []byte, b KeyBundle) []byte {
	buf = binary.BigEndian.AppendUint32(buf, b.NodeID)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(b.Blob)))
	return append(buf, b.Blob...)
}

func (h *HandshakeInit) Marshal() []byte {
	buf := make([]byte, 0, 128+len(h.RouteVector))
	buf = binary.BigEndian.AppendUint32(buf, h.SessionID)
	buf = binary.BigEndian.AppendUint64(buf, uint64(h.Timestamp))
	buf = append(buf, h.TotalHops)
	buf = binary.BigEndian.AppendUint32(buf, h.ExitNodeID)
	buf = append(buf, h.ClientXPub[:]...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(h.ClientEdPub)))
	buf = append(buf, h.ClientEdPub...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(h.Signature)))
	buf = append(buf, h.Signature...)
	buf = append(buf, h.RouteVector...)
	buf = append(buf, byte(len(h.Bundles)))
	for _, b := range h.Bundles {
		buf = appendBundle(buf, b)
	}
	return buf
}

func (h *HandshakeAck) Marshal() []byte {
	buf := make([]byte, 0, 64)
	buf = binary.BigEndian.AppendUint32(buf, h.SessionID)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(h.Signature)))
	buf = append(buf, h.Signature...)
	buf = append(buf, byte(len(h.Bundles)))
	for _, b := range h.Bundles {
		buf = appendBundle(buf, b)
	}
	return buf
}

func UnmarshalHandshakeInit(data []byte) (*HandshakeInit, error) {
	rest := data
	take := func(n int) ([]byte, error) {
		if len(rest) < n {
			return nil, io.ErrShortBuffer
		}
		b := rest[:n]
		rest = rest[n:]
		return b, nil
	}
	h := &HandshakeInit{}
	b, err := take(4)
	if err != nil {
		return nil, err
	}
	h.SessionID = binary.BigEndian.Uint32(b)
	if b, err = take(8); err != nil {
		return nil, err
	}
	h.Timestamp = int64(binary.BigEndian.Uint64(b))
	if b, err = take(1); err != nil {
		return nil, err
	}
	h.TotalHops = b[0]
	if b, err = take(4); err != nil {
		return nil, err
	}
	h.ExitNodeID = binary.BigEndian.Uint32(b)
	if b, err = take(32); err != nil {
		return nil, err
	}
	copy(h.ClientXPub[:], b)
	if b, err = take(2); err != nil {
		return nil, err
	}
	edLen := int(binary.BigEndian.Uint16(b))
	if b, err = take(edLen); err != nil {
		return nil, err
	}
	h.ClientEdPub = ed25519.PublicKey(b)
	if b, err = take(2); err != nil {
		return nil, err
	}
	sigLen := int(binary.BigEndian.Uint16(b))
	if b, err = take(sigLen); err != nil {
		return nil, err
	}
	h.Signature = b
	if b, err = take(int(h.TotalHops) * 4); err != nil {
		return nil, err
	}
	h.RouteVector = b
	if b, err = take(1); err != nil {
		return nil, err
	}
	n := int(b[0])
	for i := 0; i < n; i++ {
		var kb KeyBundle
		if b, err = take(4); err != nil {
			return nil, err
		}
		kb.NodeID = binary.BigEndian.Uint32(b)
		if b, err = take(2); err != nil {
			return nil, err
		}
		blobLen := int(binary.BigEndian.Uint16(b))
		if b, err = take(blobLen); err != nil {
			return nil, err
		}
		kb.Blob = b
		h.Bundles = append(h.Bundles, kb)
	}
	return h, nil
}

func UnmarshalHandshakeAck(data []byte) (*HandshakeAck, error) {
	rest := data
	take := func(n int) ([]byte, error) {
		if len(rest) < n {
			return nil, io.ErrShortBuffer
		}
		b := rest[:n]
		rest = rest[n:]
		return b, nil
	}
	h := &HandshakeAck{}
	b, err := take(4)
	if err != nil {
		return nil, err
	}
	h.SessionID = binary.BigEndian.Uint32(b)
	if b, err = take(2); err != nil {
		return nil, err
	}
	sigLen := int(binary.BigEndian.Uint16(b))
	if b, err = take(sigLen); err != nil {
		return nil, err
	}
	h.Signature = b
	if b, err = take(1); err != nil {
		return nil, err
	}
	n := int(b[0])
	for i := 0; i < n; i++ {
		var kb KeyBundle
		if b, err = take(4); err != nil {
			return nil, err
		}
		kb.NodeID = binary.BigEndian.Uint32(b)
		if b, err = take(2); err != nil {
			return nil, err
		}
		blobLen := int(binary.BigEndian.Uint16(b))
		if b, err = take(blobLen); err != nil {
			return nil, err
		}
		kb.Blob = b
		h.Bundles = append(h.Bundles, kb)
	}
	return h, nil
}
