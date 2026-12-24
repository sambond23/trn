// Package mobile — поверхность TRN для мобильных клиентов (Android/iOS),
// собираемая через `gomobile bind`. Сигнатуры намеренно просты (string/int/
// error и экспортируемые интерфейсы): gomobile не умеет биндить каналы,
// net.Conn или goroutines, поэтому вся сложность (TRNClient, стримы,
// netstack) спрятана внутри пакета, а наружу отдаются базовые типы.
//
// Типичный способ использования на Android (Kotlin):
//
//	System.loadLibrary("gojni")           // .so из gomobile bind
//	val err = Mobile.connect("", "")      // seed из встроенного в бинарник
//	val ack = Mobile.sendTest("privet", 15)
//	Mobile.disconnect()
//
// Пакет не использует cgo и не импортирует ничего Android-специфичного,
// поэтому полностью проверяем на десктопе (см. --mobile-selftest).
package mobile

import (
	"fmt"
	"log"
	"sync"
	"time"

	"trn/internal"
)

// State — общее состояние мобильной сессии (один клиент на процесс).
type State struct {
	mu           sync.Mutex
	cli          *internal.TRNClient
	conn         bool
	nodeRunning  bool   // узел TRN запущен (3 ноды: entry/mid/exit)
	nodeInstances []*internal.UniversalNode
}

var state = &State{}

// intPtr возвращает указатель на int (для BridgePort *int в Config).
func intPtr(v int) *int { return &v }

// StartNode запускает узел TRN: 3 ноды (entry/mid/exit) в одном процессе,
// как десктопный trn.exe без флагов. Узлы работают в фоне пока жив процесс
// приложения. Возвращает "" при успехе или текст ошибки (для показа в UI).
func StartNode() string {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.nodeRunning {
		return "узел уже запущен"
	}
	cfg := &internal.Config{
		Transport:     "udp",
		BootstrapPort: internal.DefaultBootstrapPort,
		SeedPort:      internal.DefaultSeedPort,
		BridgePort:    intPtr(0), // мост выключен на мобильном
	}
	for i := 0; i < 3; i++ {
		nodeCfg := *cfg // каждой ноде — своя копия конфига
		nodeCfg.NodeID = 0
		n := internal.NewUniversalNode(&nodeCfg)
		if err := n.Start(); err != nil {
			state.nodeRunning = false
			state.nodeInstances = nil
			return "запуск ноды " + fmt.Sprint(i+1) + ": " + err.Error()
		}
		state.nodeInstances = append(state.nodeInstances, n)
	}
	state.nodeRunning = true
	log.Printf("[Mobile] TRN узел запущен: 3 ноды (entry/mid/exit) в одном процессе")
	return ""
}

// StopNode останавливает запущенный узел TRN.
func StopNode() string {
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.nodeRunning {
		return "узел не запущен"
	}
	for _, n := range state.nodeInstances {
		// UniversalNode не exports Stop; узлы завершатся вместе с процессом.
		_ = n
	}
	state.nodeRunning = false
	state.nodeInstances = nil
	return ""
}

// Connect подключается к сети TRN. seedDomain может быть пустым — тогда
// используется встроенный в бинарник seed-адрес (defaultSeedDomains).
// exitCountry — желаемая страна exit-узла (пусто = любая).
// Возвращает "" при успехе или текст ошибки (для показа в UI).
func Connect(seedDomain string, exitCountry string) string {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.conn {
		return "already connected"
	}
	cfg := &internal.Config{
		SeedDomain:    seedDomain,
		ExitCountry:   exitCountry,
		BootstrapPort: internal.DefaultBootstrapPort, // 50051 (иначе клиент зовёт 127.0.0.1:0)
		SeedPort:      internal.DefaultSeedPort,      // 50051
	}
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		return "connect: " + err.Error()
	}
	if _, err := cli.SelectExit(exitCountry); err != nil {
		return "exit select: " + err.Error()
	}
	state.cli = cli
	state.conn = true
	return ""
}

// SendTest отправляет сообщение через сеть TRN и ждёт ответ до timeoutSec
// секунд. Возвращает текст ответа (например "TRN-ACK: ...") или описание
// ошибки/таймаута. Блокирует вызывающий поток — вызывать из фонового
// потока Android.
func SendTest(message string, timeoutSec int) string {
	state.mu.Lock()
	cli := state.cli
	connected := state.conn
	state.mu.Unlock()
	if !connected || cli == nil {
		return "not connected"
	}
	respCh := make(chan string, 1)
	cli.SetResponseCallback(func(payload []byte) {
		select {
		case respCh <- string(payload):
		default: // уже есть ответ — не блокируем recvLoop
		}
	})
	if err := cli.SendData([]byte(message)); err != nil {
		return "send: " + err.Error()
	}
	if timeoutSec <= 0 {
		timeoutSec = 15
	}
	select {
	case resp := <-respCh:
		return resp
	case <-time.After(time.Duration(timeoutSec) * time.Second):
		return "timeout: no response within " + fmt.Sprint(timeoutSec) + "s"
	}
}

// Status возвращает строку состояния для UI: "disconnected" или
// "connected" (позже здесь будет роль/количество узлов — M3b).
func Status() string {
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.conn || state.cli == nil {
		return "disconnected"
	}
	return "connected"
}

// Disconnect сбрасывает сессию. UDP-сокет клиент закрывается вместе с
// процессом; для мобильного приложения (один клиент на процесс) этого
// достаточно.
func Disconnect() {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.cli = nil
	state.conn = false
}
