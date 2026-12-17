package internal

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
)

// ---------- Протокол стримов (туннель IP-трафика через TRN) ----------
//
// Стримы мультиплексируются поверх ОДНОЙ TRN-сессии (один маршрут +
// ключи). Управление и данные идут в открытом exit-узле plaintext-полезной
// нагрузке пакетов с флагом FlagStream: клиент шлёт StreamMsg по прямому
// пути (лук), exit отвечает и стримит данные обратно пакетами FlagReturn
// (шифрует только своим слоем, mid/entry пересылают вслепую).
//
// Это основа Фазы 2 (туннель «все приложения через TRN»): Android-клиент
// (VpnService + netstack) будет превращать IP-пакеты в байтовые потоки и
// каждый поток открывать как стрим с целью «dial host:port»; exit-узел
// становится прокси-шлюзом. Здесь (M1/M2) проверяется ядро на десктопе.

// Типы сообщений стрима.
const (
	StreamOpen    byte = 1 // клиент → exit: .Body = "host:port" (или "echo")
	StreamOpenOK  byte = 2 // exit → клиент: цель достигнута
	StreamOpenErr byte = 3 // exit → клиент: .Body = причина отказа
	StreamData    byte = 4 // двунаправленно: .Body = байты потока
	StreamClose   byte = 5 // любая сторона: закрыть стрим
	StreamReset   byte = 6 // ошибка/обрыв: закрываем без graceful
)

// MaxStreamChunk — размер байтов потока на один StreamData-пакет. Держим
// в пределах maxPlainPayload, чтобы пакет гарантированно влазил в один
// UDP-датаграмм (фрагментация Шамира для стримов не используется).
const MaxStreamChunk = 1200

// StreamMsg — сообщение стрима внутри полезной нагрузки пакета FlagStream.
type StreamMsg struct {
	Type     byte
	StreamID uint32
	Body     []byte
}

func (m *StreamMsg) Marshal() []byte {
	buf := make([]byte, 0, 5+len(m.Body))
	buf = append(buf, m.Type)
	buf = binary.BigEndian.AppendUint32(buf, m.StreamID)
	buf = append(buf, m.Body...)
	return buf
}

func UnmarshalStreamMsg(data []byte) (*StreamMsg, error) {
	if len(data) < 5 {
		return nil, io.ErrShortBuffer
	}
	return &StreamMsg{
		Type:     data[0],
		StreamID: binary.BigEndian.Uint32(data[1:5]),
		Body:     data[5:],
	}, nil
}

// streamOpenBody кодирует цель стрима: "host:port" либо спец-цель "echo".
func streamOpenBody(host string, port int) []byte {
	if host == "echo" {
		return []byte("echo")
	}
	return []byte(net.JoinHostPort(host, strconv.Itoa(port)))
}

// ---------- Клиентская сторона стрима ----------

// Stream — открытый клиентом двусторонний поток через TRN.
type Stream struct {
	ID     uint32
	cli    *TRNClient
	dataCh chan []byte   // входящие байты от exit
	openCh chan error    // результат открытия (nil = OK), ёмкость 1
	doneCh chan struct{} // закрыт при завершении стрима
	once   sync.Once     // защита от двойного закрытия каналов
	mu     sync.Mutex
	closed bool
}

// Read возвращает следующий кусок данных от exit (блокируется до прихода
// данных или закрытия стрима). Возвращает io.EOF, когда стрим закрыт
// удалённой стороной (или сбросом).
func (s *Stream) Read(buf []byte) (int, error) {
	select {
	case d, ok := <-s.dataCh:
		if !ok {
			return 0, io.EOF
		}
		return copy(buf, d), nil
	case <-s.doneCh:
		return 0, io.EOF
	}
}

// Write отправляет байты в exit, нарезая на пакеты ≤ MaxStreamChunk.
func (s *Stream) Write(data []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("stream closed")
	}
	s.mu.Unlock()
	for len(data) > 0 {
		chunk := data
		if len(chunk) > MaxStreamChunk {
			chunk = chunk[:MaxStreamChunk]
		}
		msg := &StreamMsg{Type: StreamData, StreamID: s.ID, Body: chunk}
		if err := s.cli.sendStreamMsg(msg); err != nil {
			return err
		}
		data = data[len(chunk):]
	}
	return nil
}

// Close закрывает стрим (отправляет StreamClose и убирает из реестра).
func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	_ = s.cli.sendStreamMsg(&StreamMsg{Type: StreamClose, StreamID: s.ID})
	s.cli.removeStream(s.ID)
	s.markClosed()
	return nil
}

// markClosed идемпотентно закрывает каналы стрима (вызывается и при
// клиентском Close, и когда exit прислал Close/Reset).
func (s *Stream) markClosed() {
	s.once.Do(func() {
		close(s.doneCh)
		close(s.dataCh)
	})
}

// pushData вызывается recvLoop-ом при входящих данных стрима.
func (s *Stream) pushData(data []byte) {
	select {
	case s.dataCh <- data:
	default:
		// буфер переполнен — дропаем, чтобы не блокировать recvLoop
	}
}

// pushOpenResult передаёт результат открытия (OPEN_OK/OPEN_ERR) в OpenStream.
func (s *Stream) pushOpenResult(err error) {
	select {
	case s.openCh <- err:
	default:
	}
}

// ---------- Exit-сторона стрима ----------

// exitStream — состояние открытого стрима на exit-узле: соединение с
// целью + всё нужное для отправки данных обратно клиенту.
//
// writeConn — сюда exit пишет байты, полученные от клиента (STREAM_DATA).
// readConn — откуда downstream-горутина читает ответ цели и шлёт клиенту.
// Для обычного dial оба равны одному сокету; для спец-цели "echo" это два
// конца net.Pipe (запись в один читается из другого) — эхо без сети.
type exitStream struct {
	streamID  uint32
	writeConn net.Conn
	readConn  net.Conn
	sessionID uint32
	key       []byte // ключ exit-слоя сессии (для шифрования обратных пакетов)
	routeVec  []byte // маршрут для forwardPacket назад
	hopIndex  byte   // позиция exit в маршруте
}
