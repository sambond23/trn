package netfilter

import (
	"bufio"
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed data/ru.cidr
var ruCIDRsEmbedded string

const (
	// DefaultCountry — страна по умолчанию для обхода местных сайтов (Россия).
	DefaultCountry = "RU"

	localCacheTTL      = 14 * 24 * time.Hour
	localHTTPTimeout   = 30 * time.Second
	localRetryCooldown = 30 * time.Minute
)

// NormalizeCountry приводит код страны (ISO 3166-1 alpha-2) к верхнему регистру.
func NormalizeCountry(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if cc == "" {
		return DefaultCountry
	}
	return cc
}

// ParsePrefixes разбирает список IPv4-подсетей (CIDR) по строкам.
// Комментарии (#) и пустые строки игнорируются; IPv6-префиксы пропускаются.
func ParsePrefixes(text string) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]struct{})
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		p = p.Masked()
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func localCachePath(cacheDir, cc string) string {
	return filepath.Join(cacheDir, "local-"+strings.ToLower(cc)+".cidr")
}

func localSourceURL(cc string) string {
	return "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/" +
		strings.ToLower(cc) + "/ipv4-aggregated.txt"
}

func embeddedCountryCIDRs(cc string) string {
	if cc == DefaultCountry {
		return ruCIDRsEmbedded
	}
	return ""
}

// LocalPrefixes возвращает IPv4-подсети страны проживания для маршрутизации
// мимо VPN (напрямую, с реального IP). Источник: кэш в cacheDir, иначе
// встроенный список (для RU). Для стран без встроенного списка и кэша
// возвращает nil — список загрузится в фоне (см. RefreshLocalPrefixesAsync).
func LocalPrefixes(country, cacheDir string) []netip.Prefix {
	cc := NormalizeCountry(country)
	if cacheDir != "" {
		if data, err := os.ReadFile(localCachePath(cacheDir, cc)); err == nil {
			if p := ParsePrefixes(string(data)); len(p) > 0 {
				return p
			}
		}
	}
	if emb := embeddedCountryCIDRs(cc); emb != "" {
		return ParsePrefixes(emb)
	}
	return nil
}

var (
	localRefreshMu   sync.Mutex
	localRefreshLast = make(map[string]time.Time)
)

// RefreshLocalPrefixesAsync в фоне обновляет список подсетей страны из сети
// (ipverse/rir-ip, агрегированные диапазоны RIR), если кэш отсутствует или
// старше localCacheTTL. Новый список начнёт использоваться при следующем
// подключении VPN.
func RefreshLocalPrefixesAsync(country, cacheDir string) {
	if cacheDir == "" {
		return
	}
	cc := NormalizeCountry(country)
	cachePath := localCachePath(cacheDir, cc)
	if st, err := os.Stat(cachePath); err == nil && time.Since(st.ModTime()) < localCacheTTL {
		return
	}
	localRefreshMu.Lock()
	if time.Since(localRefreshLast[cc]) < localRetryCooldown {
		localRefreshMu.Unlock()
		return
	}
	localRefreshLast[cc] = time.Now()
	localRefreshMu.Unlock()
	go refreshLocalPrefixes(cc, cachePath)
}

func refreshLocalPrefixes(cc, cachePath string) {
	start := time.Now()
	client := &http.Client{Timeout: localHTTPTimeout}
	req, err := http.NewRequest(http.MethodGet, localSourceURL(cc), nil)
	if err != nil {
		log.Printf("[LocalBypass] %s: %v", cc, err)
		return
	}
	req.Header.Set("User-Agent", "TRN/1.0 (local cidr updater)")
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("[LocalBypass] %s: загрузка списка подсетей не удалась: %v", cc, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("[LocalBypass] %s: загрузка списка подсетей: HTTP %d", cc, resp.StatusCode)
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		log.Printf("[LocalBypass] %s: чтение списка: %v", cc, err)
		return
	}
	prefixes := ParsePrefixes(string(body))
	if len(prefixes) == 0 {
		log.Printf("[LocalBypass] %s: пустой список подсетей, обновление отклонено", cc)
		return
	}
	if err := writeFileAtomic(cachePath, bytes.TrimSpace(body), 0o644); err != nil {
		log.Printf("[LocalBypass] %s: сохранить кэш %s: %v", cc, cachePath, err)
		return
	}
	log.Printf("[LocalBypass] %s: список подсетей обновлён: %d префиксов за %s (применится при следующем подключении)",
		cc, len(prefixes), time.Since(start).Round(time.Millisecond))
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp", path)
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
