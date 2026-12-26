package internal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
)

// secretBox — симметричное шифрование (AES-256-GCM) вкомпилированных
// секретов сборки (в частности seed-адреса сети).
//
// Схема:
//   plaintext = seed-адрес (строка "host:port" или домен)
//   nonce     = случайные 12 байт (хранятся в бинарнике)
//   key       = SHA-256(buildSalt || nonce)
//   blob      = prefix || nonce || AES-GCM(key, plaintext)
//
// buildSalt — константа сборки (internal/build/salt.go), генерится
// scripts/gen-salt.ps1 и НЕ лежит в git. seed.txt тоже не в git.
//
// Назначение: в релизных сборках seed-адрес есть (запуск без настройки),
// но в бинарнике он не лежит открытым текстом — casual-поиск строк
// (strings, grep) его не найдёт. Это защита от «ленивого» извлечения,
// НЕ от целевого reverse engineering: ключ выводится из nonce, который
// присутствует в бинарнике, поэтому determined реверсер его достанет.
// Скрыть seed от целевого аналитика нельзя ни одним способом — узлу всё
// равно нужно узнать адрес, чтобы подключиться.
//
// Формат blob (для генератора и десериализатора):
//   [8 байт]  "TRNSEED1"  (маркер, чтобы код знал где искать)
//   [12 байт] nonce AES-GCM
//   [N байт]  ciphertext = AES-GCM(key, plaintext)

const (
	// SecretBoxPrefix — маркер начала blob-а в бинарнике.
	SecretBoxPrefix = "TRNSEED1"
	// secretNonceLen — длина nonce AES-GCM (стандартная, 12 байт).
	secretNonceLen = 12
)

// secretBoxKey выводит ключ из соли сборки и nonce.
func secretBoxKey(salt, nonce []byte) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write(nonce)
	return h.Sum(nil)
}

// SecretBoxEncrypt шифрует seed-адрес для вкомпиляции в сборку.
// salt — константа сборки (build.BuildSalt), plaintext — seed-строка.
// Возвращает blob вида prefix || nonce || ciphertext.
func SecretBoxEncrypt(salt, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, secretNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	key := secretBoxKey(salt, nonce)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	blob := make([]byte, 0, len(SecretBoxPrefix)+len(nonce)+len(plaintext)+gcm.Overhead())
	blob = append(blob, []byte(SecretBoxPrefix)...)
	blob = append(blob, nonce...)
	blob = gcm.Seal(blob, nonce, plaintext, nil)
	return blob, nil
}

// SecretBoxDecrypt расшифровывает blob из бинарника.
// salt — та же константа сборки (build.BuildSalt).
func SecretBoxDecrypt(salt, blob []byte) ([]byte, error) {
	prefix := []byte(SecretBoxPrefix)
	if len(blob) < len(prefix)+secretNonceLen {
		return nil, errors.New("secret blob too short")
	}
	if string(blob[:len(prefix)]) != string(prefix) {
		return nil, errors.New("bad secret blob prefix")
	}
	rest := blob[len(prefix):]
	nonce := rest[:secretNonceLen]
	ciphertext := rest[secretNonceLen:]
	key := secretBoxKey(salt, nonce)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}