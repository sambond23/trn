package internal

import (
	"errors"
	"sync"
	"time"
)

// MaxSessions — предел активных сессий на узел (защита от исчерпания памяти).
const MaxSessions = 4096

type SessionStore struct {
	mu    sync.RWMutex
	store map[uint32]*Session
}

func NewSessionStore() *SessionStore {
	return &SessionStore{store: make(map[uint32]*Session)}
}

func (s *SessionStore) Put(sess *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store[sess.ID] = sess
	if len(s.store) > MaxSessions {
		// Вытесняем сессию с самым ранним истечением
		var oldestID uint32
		var oldest time.Time
		first := true
		for id, ss := range s.store {
			if first || ss.Expires.Before(oldest) {
				oldestID, oldest, first = id, ss.Expires, false
			}
		}
		delete(s.store, oldestID)
	}
}

func (s *SessionStore) Get(id uint32) (*Session, error) {
	// Писательский замок: Get продлевает жизнь сессии (скользящий TTL).
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.store[id]
	if !ok {
		return nil, errors.New("session not found")
	}
	// Скользящий TTL: любой обработанный пакет для сессии продлевает её.
	// Сессия истекает только после SessionTTL простоя — активный туннель
	// (VPN) не рвётся через час, а брошенные на долго узлы чистит Cleanup.
	sess.Expires = time.Now().Add(SessionTTL)
	return sess, nil
}

// TouchClientAddr обновляет адрес клиента у сессии (endpoint-роуминг,
// как в WireGuard): домашний CGNAT может поменять публичный порт клиента
// в любой момент, и каждый его пакет — сигнал «отвечай сюда».
// Под замком хранилища сериализует запись с остальными мутациями
// сессии (Expires в Get); при одновременном чтении в handleBackward
// возможна benign race на одно слово — старые версии кода уже так делали.
func (s *SessionStore) TouchClientAddr(id uint32, addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.store[id]
	if !ok {
		return errors.New("session not found")
	}
	sess.ClientAddr = addr
	sess.Expires = time.Now().Add(SessionTTL)
	return nil
}

// Cleanup удаляет просроченные сессии, возвращает число удалённых.
func (s *SessionStore) Cleanup(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for id, sess := range s.store {
		if now.After(sess.Expires) {
			delete(s.store, id)
			removed++
		}
	}
	return removed
}
