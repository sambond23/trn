package internal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
)

// ---------- SOCKS5 (RFC 1928) → TRN-стрим мост ----------
//
// Локальный SOCKS5-сервер (для tun2socks или любого SOCKS5-клиента): каждое
// входящее соединение разбирается как SOCKS5 CONNECT, цель передаётся в
// TRN-стрим (StreamOpen "host:port"), exit-узел диалит цель и проксирует
// байты, а мост ретранслирует между SOCKS5-соединением и TRN-стримом.
//
// Это клиентская половина туннеля «все приложения через TRN» (путь B):
// tun2socks гонит IP-пакеты приложений как SOCKS5 в этот мост, мост — в
// TRN-стримы, exit (без изменений) — в интернет. Exit-узел здесь не
// меняется: он уже умеет «dial host:port + прокси байты» (M2).
//
// Поддерживается: no-auth (0x00), CONNECT (TCP). UDP ASSOCIATE и other
// auth methods — не реализованы (вернём отказ). Ограничение MVP: один
// TRNClient не многопоточен для одновременных стримов-отправок, поэтому
// мост рассчитан на умеренную конкурентность (десктоп-тест — одно
// соединение; многопоточная доводка — задача на устройстве).

// Socks5Bridge — локальный SOCKS5-сервер, мостирующий в TRN-стримы.
type Socks5Bridge struct {
	cli *TRNClient
	ln  net.Listener
}

// NewSocks5Bridge создаёт мост, слушающий addr (например "127.0.0.1:0" —
// случайный свободный порт; адрес затем через Addr()).
func NewSocks5Bridge(cli *TRNClient, addr string) (*Socks5Bridge, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Socks5Bridge{cli: cli, ln: ln}, nil
}

// Addr возвращает локальный адрес моста (для передачи в tun2socks).
func (b *Socks5Bridge) Addr() string { return b.ln.Addr().String() }

// Serve.accepts-цикл; блокируется. Каждый CONNECT — в своей горутине.
func (b *Socks5Bridge) Serve() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			log.Printf("[Socks5] accept: %v", err)
			return
		}
		go b.handle(conn)
	}
}

// Close останавлирует мост.
func (b *Socks5Bridge) Close() error { return b.ln.Close() }

// handle обрабатывает одно SOCKS5-соединение: handshake → CONNECT →
// TRN-стрим → ретрансляция байтов в обе стороны.
func (b *Socks5Bridge) handle(conn net.Conn) {
	defer conn.Close()
	if err := b.socksHandshake(conn); err != nil {
		log.Printf("[Socks5] handshake: %v", err)
		return
	}
	host, port, err := b.readConnectRequest(conn)
	if err != nil {
		log.Printf("[Socks5] request: %v", err)
		return
	}
	log.Printf("[Socks5] CONNECT %s:%d — opening TRN stream", host, port)

	stream, err := b.cli.OpenStream(host, port)
	if err != nil {
		// отказ: general SOCKS5 failure
		b.writeReply(conn, 0x01)
		log.Printf("[Socks5] stream open %s:%d failed: %v", host, port, err)
		return
	}
	defer stream.Close()
	// успех: BND адрес — заглушка 0.0.0.0:0 (клиент его не использует)
	if err := b.writeReply(conn, 0x00); err != nil {
		return
	}
	log.Printf("[Socks5] stream established, relaying %s:%d", host, port)
	b.relay(conn, stream)
}

// socksHandshake: версия/методы → выбор no-auth (0x00).
func (b *Socks5Bridge) socksHandshake(conn net.Conn) error {
	var verNMethods [2]byte
	if _, err := io.ReadFull(conn, verNMethods[:]); err != nil {
		return err
	}
	if verNMethods[0] != 0x05 {
		return fmt.Errorf("not SOCKS5 (ver=%d)", verNMethods[0])
	}
	methods := make([]byte, verNMethods[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	// отвечаем no-auth (0x00). other methods игнорируем (клиент должен
	// уметь no-auth; tun2socks по умолчанию шлёт 0x00).
	_, err := conn.Write([]byte{0x05, 0x00})
	return err
}

// readConnectRequest читает SOCKS5 CONNECT-запрос и возвращает цель.
func (b *Socks5Bridge) readConnectRequest(conn net.Conn) (string, int, error) {
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return "", 0, err
	}
	if head[0] != 0x05 {
		return "", 0, errors.New("bad socks version in request")
	}
	if head[1] != 0x01 { // CONNECT
		// команда не SUPPORTED — вежливый отказ (command not allowed)
		b.writeReplyRaw(conn, 0x07)
		return "", 0, fmt.Errorf("unsupported command %d (only CONNECT)", head[1])
	}
	// head[2] — RSV (0x00)
	var host string
	switch head[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	case 0x03: // домен
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return "", 0, err
		}
		dom := make([]byte, lb[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	default:
		b.writeReplyRaw(conn, 0x08) // address type not supported
		return "", 0, fmt.Errorf("unsupported atyp %d", head[3])
	}
	var portb [2]byte
	if _, err := io.ReadFull(conn, portb[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(portb[:])), nil
}

// writeReply отправляет успех/отказ с BND-заглушкой 0.0.0.0:0.
func (b *Socks5Bridge) writeReply(conn net.Conn, rep byte) error {
	_, err := conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

func (b *Socks5Bridge) writeReplyRaw(conn net.Conn, rep byte) {
	_, _ = conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

// relay ретранслирует байты между SOCKS5-соединением и TRN-стримом в обе
// стороны. Завершается, когда любая сторона закрылась.
func (b *Socks5Bridge) relay(socks net.Conn, stream *Stream) {
	// upstream: SOCKS5-клиент → TRN-стрим
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := socks.Read(buf)
			if n > 0 {
				if werr := stream.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		stream.Close() // EOF/ошибка чтения — закрываем стрим
	}()
	// downstream: TRN-стрим → SOCKS5-клиент (в этом же горутине, блокируем)
	buf := make([]byte, 32*1024)
	for {
		n, err := stream.Read(buf)
		if n > 0 {
			if _, werr := socks.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	socks.Close()
}
