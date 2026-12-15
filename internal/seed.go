package internal

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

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
