package internal

// UDP hole punching (cone NAT): позволяет узлу за домашним роутером (NAT)
// стать полноценным реле сети, несмотря на приватный адрес.
//
// Схема (минимальная, STUN-подобная):
//  1. NAT-узел периодически шлёт служебный «punch request» из своего data-
//     сокета на data-порт публичного пира. Это (а) держит NAT-маппинг
//     data-порта живым и (б) позволяет пиру увидеть публичный адрес узла.
//  2. Публичный пир, получив запрос, отвечает «punch reply» с наблюдаемым
//     исходным адресом (публичный IP:порт) — как минималистичный STUN-сервер.
//     Ответ отправляется из того же data-сокета, поэтому приходит на
//     исходный порт узла.
//  3. NAT-узел анонсирует в реестре этот публичный эндпоинт вместо
//     приватного IP. Остальные узлы шлют ему трафик на публичный эндпоинт,
//     а роутер (cone NAT) форвардит входящее на data-сокет, т.к. маппинг
//     поддерживается живым keepalive'ом.
//
// Ограничение: работает для cone NAT (full / limited / port-restricted —
// большинство домашних роутеров). Symmetric NAT (некоторые провайдеры/CGNAT)
// требует relay через seed — не реализовано (отдельный шаг при необходимости).
//
// Аддитивно: публичные узлы не затронуты — проверка маркеров в dispatchPacket
// дешёвая и не может столкнуться с трафиком TRN (те начинаются с Version=0x03,
// а первый байт punch-пакета — 0x54).

import (
	"encoding/binary"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	// Магические маркеры служебных punch-пакетов ("TRNP"/"TRNQ").
	punchReqMagic = 0x54524E50
	punchRepMagic = 0x54524E51

	punchReqLen = 4
	punchRepLen = 10 // magic(4) + IPv4(4) + port(2)

	punchKeepAlive    = 20 * time.Second // период обновления NAT-маппинга
	punchInitialRetry = 3 * time.Second  // частые попытки, пока эндпоинт не найден
	punchTimeout      = 3 * time.Second  // ожидание STUN-ответа
)

func isPunchRequest(data []byte) bool {
	return len(data) >= punchReqLen && binary.BigEndian.Uint32(data[0:4]) == punchReqMagic
}

func isPunchReply(data []byte) bool {
	return len(data) >= punchRepLen && binary.BigEndian.Uint32(data[0:4]) == punchRepMagic
}

func buildPunchRequest() []byte {
	b := make([]byte, punchReqLen)
	binary.BigEndian.PutUint32(b, punchReqMagic)
	return b
}

// buildPunchReply — ответ с наблюдаемым源 адресом отправителя (STUN-подобный).
func buildPunchReply(observed *net.UDPAddr) []byte {
	b := make([]byte, punchRepLen)
	binary.BigEndian.PutUint32(b[0:4], punchRepMagic)
	if ip4 := observed.IP.To4(); ip4 != nil {
		copy(b[4:8], ip4)
	}
	binary.BigEndian.PutUint16(b[8:10], uint16(observed.Port))
	return b
}

func parsePunchReply(data []byte) string {
	if !isPunchReply(data) {
		return ""
	}
	ip := net.IPv4(data[4], data[5], data[6], data[7]).String()
	port := binary.BigEndian.Uint16(data[8:10])
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

// PunchHelper — клиентская часть: периодический STUN-запрос к публичному пиру
// (keepalive NAT + определение публичного эндпоинта) с колбэком на эндпоинт.
type PunchHelper struct {
	conn       *net.UDPConn          // data-сокет узла (шлёт запросы, ответы приходят через dispatchPacket)
	getPeer    func() (string, bool) // публично достижимый адрес "ip:port" из реестра
	onEndpoint func(string)          // колбэк: найден публичный эндпоинт
	replyCh    chan string           // STUN-ответы (клаётся из dispatchPacket.onReply)
	stop       chan struct{}
	stopOnce   sync.Once
}

func NewPunchHelper(conn *net.UDPConn, getPeer func() (string, bool), onEndpoint func(string)) *PunchHelper {
	return &PunchHelper{
		conn:       conn,
		getPeer:    getPeer,
		onEndpoint: onEndpoint,
		replyCh:    make(chan string, 1),
		stop:       make(chan struct{}),
	}
}

func (p *PunchHelper) Start() { go p.loop() }

func (p *PunchHelper) loop() {
	// Агрессивный начальный STUN, пока не найден первый публичный эндпоинт:
	// узел не должен надолго остаться с приватным адресом в реестре.
	for {
		select {
		case <-p.stop:
			return
		case <-time.After(punchInitialRetry):
		}
		if p.stunOnce() {
			break
		}
	}
	// Дальше — редкий keepalive, держащий NAT-маппинг живым.
	ticker := time.NewTicker(punchKeepAlive)
	defer ticker.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-ticker.C:
			p.stunOnce()
		}
	}
}

// stunOnce — один раунд STUN: запрос публичному пиру + ожидание ответа.
// Возвращает true, если эндпоинт получен.
func (p *PunchHelper) stunOnce() bool {
	peer, ok := p.getPeer()
	if !ok {
		return false // публичного пира в реестре ещё нет
	}
	udpAddr, err := net.ResolveUDPAddr("udp", peer)
	if err != nil {
		return false
	}
	if _, err := p.conn.WriteToUDP(buildPunchRequest(), udpAddr); err != nil {
		return false
	}
	select {
	case ep := <-p.replyCh:
		p.onEndpoint(ep)
		return true
	case <-time.After(punchTimeout):
		return false
	case <-p.stop:
		return false
	}
}

// onReply вызывается из dispatchPacket, когда на data-сокет пришёл punch-ответ.
func (p *PunchHelper) onReply(data []byte) {
	if ep := parsePunchReply(data); ep != "" {
		select {
		case p.replyCh <- ep:
		default: // канал занят — устаревший ответ, отбрасываем
		}
	}
}

func (p *PunchHelper) Stop() {
	p.stopOnce.Do(func() { close(p.stop) })
}
