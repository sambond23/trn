package internal

import (
	"bytes"
	"testing"

	"trn/internal/build"
)

func TestSecretBoxRoundTrip(t *testing.T) {
	salt := []byte("0123456789abcdef0123456789abcdef")
	seed := "203.0.113.10:50051"

	blob, err := SecretBoxEncrypt(salt, []byte(seed))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !bytes.HasPrefix(blob, []byte(SecretBoxPrefix)) {
		t.Fatalf("blob has no prefix")
	}
	if bytes.Contains(blob, []byte(seed)) {
		t.Fatalf("plaintext leaked into blob")
	}

	plain, err := SecretBoxDecrypt(salt, blob)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(plain) != seed {
		t.Fatalf("decrypt mismatch: %q != %q", plain, seed)
	}
}

func TestSecretBoxWrongSalt(t *testing.T) {
	blob, err := SecretBoxEncrypt([]byte("salt-A"), []byte("host:1"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := SecretBoxDecrypt([]byte("salt-B"), blob); err == nil {
		t.Fatalf("expected decrypt to fail with wrong salt")
	}
}

func TestSecretBoxCorrupt(t *testing.T) {
	blob, err := SecretBoxEncrypt([]byte("s"), []byte("seed.example.net:50051"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	blob[len(blob)-1] ^= 0xFF
	if _, err := SecretBoxDecrypt([]byte("s"), blob); err == nil {
		t.Fatalf("expected decrypt to fail on corrupt blob")
	}
}

func TestLoadEmbeddedSeedEmptyBlob(t *testing.T) {
	// В dev-сборке (пустой SeedBlob) loadEmbeddedSeed должен вернуть nil
	// без ошибки. Тест валидирует ветку без зависимости от build-тегов.
	// Реальные release-константы проверяются smoke-тестом сборки.
	if len(build.SeedBlob) != 0 {
		t.Skip("release secrets present; skipping empty-blob check")
	}
	got := loadEmbeddedSeed()
	if len(got) != 0 {
		t.Fatalf("expected empty embedded seed, got %v", got)
	}
}