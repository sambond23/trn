package internal

import (
	"errors"
	"fmt"
	"net"
	"strconv"
)

// SeedResolver — источник gRPC-адресов seed-узлов сети по домену.
type SeedResolver interface {
	Resolve(domain string, port int) ([]string, error)
}

// dnsSeedResolver — резолвит seed-домен в A/AAAA-записи (как DNS seeds
// в Bitcoin: зона домена содержит адреса узлов сети).
type dnsSeedResolver struct{}

func (dnsSeedResolver) Resolve(domain string, port int) ([]string, error) {
	if domain == "" {
		return nil, errors.New("empty seed domain")
	}
	ips, err := net.LookupIP(domain)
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
		return nil, fmt.Errorf("seed domain %s has no A/AAAA records", domain)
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