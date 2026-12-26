// Package build содержит константы сборки TRN: соль для шифрования
// вкомпилированного seed-адреса и сам зашифрованный blob.
//
// Dev-сборка (без тегов): пустые константы из этого файла — seed не
// вкомпилирован, пользователь задаёт его сам (TRN_SEED_DOMAIN / конфиг /
// поле в Android).
//
// Релизная сборка: `go build -tags release_secrets` — подключаются файлы
// salt.go + seed_blob.go, сгенерированные `go run ./cmd/genbuildsecrets`
// из локального seed.txt (эти файлы и seed.txt в .gitignore).
//
//go:build !release_secrets

package build

// BuildSalt — соль для вывода ключа шифрования seed-адреса
// (internal.SecretBoxEncrypt/Decrypt). Пустая в dev-сборке.
var BuildSalt = []byte{}

// SeedBlob — зашифрованный seed-адрес (SecretBoxPrefix || nonce ||
// ciphertext). Пустой срез = seed не вкомпилирован.
var SeedBlob = []byte{}