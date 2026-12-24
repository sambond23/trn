package internal

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Bridge — WebSocket-мост на localhost (только 127.0.0.1): браузерные
// приложения работают с сетью TRN через локальный демон trn.
//
// Протокол (текстовые WebSocket-сообщения, JSON):
//
//	-> {"type":"send","message":"текст"}  (или обычный текст = send)
//	-> {"type":"status"}
//	<- {"type":"ready"}                  сеть готова к отправке
//	<- {"type":"sent","message":"..."}   сообщение передано в сеть
//	<- {"type":"response","message":"..."} ответ из сети (асинхронно)
//	<- {"type":"status","ready":bool,...} состояние
//	<- {"type":"error","error":"..."}
//
// Безопасность: сервер слушает только loopback. При заданном bridge_token
// подключение требует ?token=... — иначе любое локальное приложение
// (и даже посторонняя webpage через ws://127.0.0.1) сможет слать сообщения.
type Bridge struct {
	port        int
	token       string
	exitCountry string
	cli         *TRNClient
	statusFn    func() map[string]any

	readyMu sync.RWMutex
	ready   bool

	upgrader websocket.Upgrader

	mu      sync.Mutex
	clients map[*websocket.Conn]*sync.Mutex
	sendMu  sync.Mutex // сериализация SendData (TRNClient не многопоточен)

	server *http.Server
}

func NewBridge(port int, token, exitCountry string, cfg *Config, statusFn func() map[string]any) *Bridge {
	b := &Bridge{
		port:        port,
		token:       token,
		exitCountry: exitCountry,
		cli:         NewTRNClient(cfg),
		statusFn:    statusFn,
		clients:     make(map[*websocket.Conn]*sync.Mutex),
		upgrader:    websocket.Upgrader{ReadBufferSize: 4096, CheckOrigin: checkBridgeOrigin},
	}
	b.cli.SetResponseCallback(func(payload []byte) {
		b.broadcast(map[string]any{"type": "response", "message": string(payload)})
	})
	return b
}

// Start запускает мост: WebSocket-сервер на 127.0.0.1 и фоновое
// подключение к сети TRN (с повторами, пока сеть не готова).
// Если порт занят (несколько узлов на одной машине) — подбирается
// следующий свободный (8765, 8766, ...).
func (b *Bridge) Start() {
	if b.port <= 0 {
		return
	}
	go b.connectLoop()

	var ln net.Listener
	var err error
	for i := 0; i < 20; i++ {
		ln, err = net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(b.port+i))
		if err == nil {
			b.port += i
			break
		}
	}
	if ln == nil {
		log.Printf("[Bridge] no free port near %d, bridge disabled: %v", b.port, err)
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", b.handleWS)
	b.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("[Bridge] WebSocket API on ws://127.0.0.1:%d (token: %s)", b.port, tokenState(b.token))
	if err := b.server.Serve(ln); err != nil {
		log.Printf("[Bridge] server failed: %v", err)
	}
}

func (b *Bridge) Stop() {
	if b.server != nil {
		b.server.Close()
	}
}

func tokenState(token string) string {
	if token == "" {
		return "не задан — доступ для всех локальных клиентов"
	}
	return "задан, требуется ?token="
}

// checkBridgeOrigin разрешает подключения к localhost-мосту из браузерных
// страниц. Мост слушает только 127.0.0.1, поэтому стандартная строгая
// сверка Origin с Host ломала бы легитимных клиентов: страница по file://
// шлёт "Origin: null", локальная http-страница на другом порту — свой
// host:port, а песочницы (OpenCode preview, Electron и т.п.) — свои схемы.
// Разрешаем: отсутствие Origin (не-браузерные клиенты), "null" (file://),
// loopback-хосты (localhost/127.0.0.1/[::1] на любом порту) и известные
// песочные схемы (oc-preview://, chrome-extension://). Чужие домены
// отклоняются — защита от cross-site WebSocket-запросов.
func checkBridgeOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	// Песочные схемы (OpenCode preview, расширения и т.п.)
	if u.Scheme == "oc-preview" || u.Scheme == "chrome-extension" || u.Scheme == "moz-extension" {
		return true
	}
	if host := u.Hostname(); host == "localhost" {
		return true
	} else if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// connectLoop подключает внутреннего клиента к сети TRN с повторами.
func (b *Bridge) connectLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	attempt := 0
	for {
		attempt++
		err := b.cli.Connect()
		if err == nil {
			_, err = b.cli.SelectExit(b.exitCountry)
		}
		if err == nil {
			b.readyMu.Lock()
			b.ready = true
			b.readyMu.Unlock()
			log.Printf("[Bridge] connected to TRN network, ready to serve browsers")
			b.broadcast(map[string]any{"type": "ready"})
			return
		}
		if attempt <= 3 || attempt%6 == 0 { // не заспамливаем лог
			log.Printf("[Bridge] waiting for TRN network (%d): %v", attempt, err)
		}
		<-ticker.C
	}
}

func (b *Bridge) isReady() bool {
	b.readyMu.RLock()
	defer b.readyMu.RUnlock()
	return b.ready
}

func (b *Bridge) handleWS(w http.ResponseWriter, r *http.Request) {
	if b.token != "" && r.URL.Query().Get("token") != b.token {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	conn, err := b.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	wmu := &sync.Mutex{}
	b.mu.Lock()
	b.clients[conn] = wmu
	b.mu.Unlock()
	log.Printf("[Bridge] browser client connected from %s", r.RemoteAddr)
	b.writeJSON(conn, wmu, map[string]any{"type": "ready", "ready": b.isReady()})

	defer func() {
		b.mu.Lock()
		delete(b.clients, conn)
		b.mu.Unlock()
		conn.Close()
		log.Printf("[Bridge] browser client disconnected")
	}()

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		b.handleMessage(conn, wmu, msg)
	}
}

func (b *Bridge) handleMessage(conn *websocket.Conn, wmu *sync.Mutex, msg []byte) {
	text := string(msg)
	var req struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(msg, &req); err != nil || req.Type == "" {
		// Не JSON или нет type — считаем обычным текстом = send
		req = struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		}{Type: "send", Message: text}
	}

	switch req.Type {
	case "send":
		if !b.isReady() {
			b.writeJSON(conn, wmu, map[string]any{"type": "error", "error": "TRN network not ready yet, try later"})
			return
		}
		b.sendMu.Lock()
		err := b.cli.SendData([]byte(req.Message))
		b.sendMu.Unlock()
		if err != nil {
			b.writeJSON(conn, wmu, map[string]any{"type": "error", "error": err.Error()})
			return
		}
		b.writeJSON(conn, wmu, map[string]any{"type": "sent", "message": req.Message})

	case "status":
		info := map[string]any{"type": "status", "ready": b.isReady()}
		if b.statusFn != nil {
			for k, v := range b.statusFn() {
				info[k] = v
			}
		}
		b.writeJSON(conn, wmu, info)

	case "ping":
		b.writeJSON(conn, wmu, map[string]any{"type": "pong"})

	default:
		b.writeJSON(conn, wmu, map[string]any{"type": "error", "error": "unknown type: " + req.Type})
	}
}

func (b *Bridge) broadcast(msg map[string]any) {
	b.mu.Lock()
	clients := make(map[*websocket.Conn]*sync.Mutex, len(b.clients))
	for c, m := range b.clients {
		clients[c] = m
	}
	b.mu.Unlock()
	for c, m := range clients {
		b.writeJSON(c, m, msg)
	}
}

func (b *Bridge) writeJSON(conn *websocket.Conn, wmu *sync.Mutex, msg map[string]any) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	wmu.Lock()
	defer wmu.Unlock()
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, data); err != nil {
		log.Printf("[Bridge] write to client failed: %v", err)
	}
}
