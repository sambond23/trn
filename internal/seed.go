package internal

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"trn/internal/build"
)

// defaultSeedDomains — встроенные seed-адреса, аналог "fallback directories"
// из Tor: знание о сети, вкомпилированное в бинарник, чтобы запуск работал
// без какой-либо настройки пользователем. Бинарник, скопированный на
// любую машину, сам найдёт сеть.
//
// Элементы: домен (A/AAAA-записи) или прямой адрес "host:port".
// Порядок поиска: seed_domain из конфига / TRN_SEED_DOMAIN → встроенные
// адреса → встречный порт своей машины.
//
// Seed вкомпилирован ЗАШИФРОВАННЫМ: в исходниках IP-адреса нет
// (defaultSeedDomains пуст), а в релизной сборке он подставляется из
// seed.txt скриптом scripts/gen-build-secrets.ps1, шифруется
// (internal.SecretBoxEncrypt) и расшифровывается init() ниже. В git
// попадают только пустые константы (internal/build/{salt,seed_blob}.go
// в .gitignore) — dev-сборка без seed штатна.
var defaultSeedDomains = loadEmbeddedSeed()

// loadEmbeddedSeed расшифровывает вкомпилированный seed-адрес из
// build.SeedBlob. Пустой blob (dev-сборка) → пустой список.
func loadEmbeddedSeed() []string {
	if len(build.SeedBlob) == 0 {
		return nil
	}
	plain, err := SecretBoxDecrypt(build.BuildSalt, build.SeedBlob)
	if err != nil {
		log.Printf("[Seed] не удалось расшифровать вкомпилированный seed: %v", err)
		return nil
	}
	s := strings.TrimSpace(string(plain))
	if s == "" {
		return nil
	}
	return []string{s}
}

// seedDomainFromEnv — seed из переменной окружения TRN_SEED_DOMAIN
// (домен или список "host:port" через запятую). Добавляется в приоритете
// после конфига: удобно для тестов и запуска без конфига.
func seedDomainFromEnv() string { return strings.TrimSpace(os.Getenv("TRN_SEED_DOMAIN")) }

// resolveSeedDomains резолвит список seed-строк (домен или "host:port")
// в gRPC-адреса; ошибки резолва логируются и пропускаются.
func resolveSeedDomains(seeds []string, port int) []string {
	var out []string
	for _, s := range seeds {
		if s == "" {
			continue
		}
		addrs, err := ResolveSeedAddrs(s, port)
		if err != nil {
			log.Printf("[Seed] resolve %q failed: %v", s, err)
			continue
		}
		out = append(out, addrs...)
	}
	return out
}

// SeedResolver — источник gRPC-адресов seed-узлов сети.
type SeedResolver interface {
	Resolve(seed string, port int) ([]string, error)
}

// dnsSeedResolver understands two forms of seed values:
//  1. domain — resolved via A/AAAA records (DNS seed, Bitcoin-style);
//     port is taken from the seed_port parameter;
//  2. list of "host:port" addresses separated by commas — used directly
//     (for local development without DNS and for nodes with known addresses).
type dnsSeedResolver struct{}

func (dnsSeedResolver) Resolve(seed string, port int) ([]string, error) {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return nil, errors.New("empty seed")
	}
	if strings.ContainsAny(seed, ":,") {
		return resolveDirectSeeds(seed, port)
	}
	ips, err := net.LookupIP(seed)
	if err != nil {
		return nil, err
	}
	if port <= 0 {
		port = DefaultSeedPort
	}
	addrs := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		a := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		addrs = append(addrs, a)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("seed domain %s has no A/AAAA records", seed)
	}
	return addrs, nil
}

// resolveDirectSeeds parses a comma-separated list of "host:port" addresses.
func resolveDirectSeeds(seed string, defaultPort int) ([]string, error) {
	if defaultPort <= 0 {
		defaultPort = DefaultSeedPort
	}
	addrs := make([]string, 0, 4)
	seen := make(map[string]struct{})
	for _, part := range strings.Split(seed, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		host, p, err := net.SplitHostPort(part)
		if err != nil {
			return nil, fmt.Errorf("invalid seed address %q (expected host:port): %w", part, err)
		}
		if host == "" {
			return nil, fmt.Errorf("invalid seed address %q: empty host", part)
		}
		if p == "" {
			p = strconv.Itoa(defaultPort)
		} else {
			if _, err := strconv.Atoi(p); err != nil {
				return nil, fmt.Errorf("invalid seed address %q: port is not a number", part)
			}
		}
		a := net.JoinHostPort(host, p)
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		addrs = append(addrs, a)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("seed %q contains no addresses", seed)
	}
	return addrs, nil
}

var seedResolver SeedResolver = dnsSeedResolver{}

// ResolveSeedAddrs возвращает gRPC-адреса seed-узлов домена.
func ResolveSeedAddrs(domain string, port int) ([]string, error) {
	return seedResolver.Resolve(domain, port)
}

// SetSeedResolver подменяет резолвер seed-адресов (тесты, нестандартный DNS).
// Передавать nil нельзя — подмена игнорируется.
func SetSeedResolver(r SeedResolver) {
	if r != nil {
		seedResolver = r
	}
}

// ResetSeedResolver восстанавливает DNS-резолвер по умолчанию.
func ResetSeedResolver() {
	seedResolver = dnsSeedResolver{}
}
