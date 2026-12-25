// Package netfilter — фильтрация трафика VPN-клиента TRN на уровне IP-пакетов:
// блокировка рекламы и трекеров по DNS-запросам, NAT виртуального DNS-сервера
// (VirtualDNS → UpstreamDNS) и списки подсетей страны проживания для обхода
// VPN по реальному IP.
//
// Пакет не зависит от ОС и платформы: используется и в Windows-VPN
// (internal/vpn), и в мобильном ядре (mobile, gomobile bind).
package netfilter

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed data/oisd_small.txt.gz
var adFallbackGZ []byte

const (
	// adCacheName — файл объединённого списка (gzip): домен на строку,
	// исключения — с префиксом "allow:".
	adCacheName     = "adblock_v1.txt.gz"
	adCacheTTL      = 7 * 24 * time.Hour
	adHTTPTimeout   = 60 * time.Second
	adRetryCooldown = 10 * time.Minute
	adMinDomains    = 1000
)

type adSource struct {
	name string
	url  string
}

// defaultAdSources — списки для периодического обновления. Встроенный
// (запасной) список — OISD small; AdGuard DNS filter добавляет мобильную
// рекламу, трекеры и блокировщики контента.
var defaultAdSources = []adSource{
	{"OISD small", "https://small.oisd.nl/domainswild"},
	{"AdGuard DNS filter", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"},
}

// domainSet — неизменяемый после сборки набор доменов: блокируемые
// (сам домен и все поддомены) и исключения.
type domainSet struct {
	block map[string]struct{}
	allow map[string]struct{}
}

func newDomainSet() *domainSet {
	return &domainSet{
		block: make(map[string]struct{}),
		allow: make(map[string]struct{}),
	}
}

func (s *domainSet) size() int {
	if s == nil {
		return 0
	}
	return len(s.block)
}

// blocked сообщает, заблокирован ли домен (или любой его родительский домен).
// Исключения (allow) проверяются первыми и распространяются на поддомены.
func (s *domainSet) blocked(domain string) bool {
	if s == nil || len(s.block) == 0 {
		return false
	}
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}
	for suf := d; ; {
		if _, ok := s.allow[suf]; ok {
			return false
		}
		i := strings.IndexByte(suf, '.')
		if i < 0 {
			break
		}
		suf = suf[i+1:]
	}
	for suf := d; ; {
		if _, ok := s.block[suf]; ok {
			return true
		}
		i := strings.IndexByte(suf, '.')
		if i < 0 {
			break
		}
		suf = suf[i+1:]
	}
	return false
}

// normalizeDomain приводит имя к нижнему регистру и убирает завершающую точку.
func normalizeDomain(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ToLower(s)
	s = strings.TrimRight(s, ".")
	return s
}

// validDomain проверяет, что строка — доменное имя (punycode/ASCII),
// а не IP-адрес, регулярное выражение или URL-путь.
func validDomain(s string) bool {
	if len(s) < 4 || len(s) > 253 {
		return false
	}
	if !strings.Contains(s, ".") {
		return false
	}
	labels := 0
	labelLen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			labelLen++
			if labelLen > 63 {
				return false
			}
		case c == '.':
			if labelLen == 0 {
				return false
			}
			labels++
			labelLen = 0
		default:
			return false
		}
	}
	if labelLen == 0 {
		return false
	}
	labels++
	// Чисто числовые метки (IPv4-адрес) доменом не считаем.
	allNumeric := true
	for _, lab := range strings.Split(s, ".") {
		for i := 0; i < len(lab); i++ {
			if lab[i] < '0' || lab[i] > '9' {
				allNumeric = false
				break
			}
		}
		if !allNumeric {
			break
		}
	}
	return !allNumeric && labels >= 2
}

// parseAdLine разбирает одну строку списка блокировки в любом из форматов:
// hosts ("0.0.0.0 domain"), Adblock ("||domain^", "@@||domain^"), OISD
// ("*.domain") или просто домен. Возвращает домен, признак исключения и ok.
func parseAdLine(line string) (domain string, exception bool, ok bool) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "@@") {
		exception = true
		line = strings.TrimPrefix(line, "@@")
	}
	// hosts-формат: "0.0.0.0 domain [комментарий]"
	if i := strings.IndexAny(line, " \t"); i > 0 {
		first := line[:i]
		if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
			rest := strings.TrimSpace(line[i+1:])
			if j := strings.IndexAny(rest, " \t#"); j >= 0 {
				rest = rest[:j]
			}
			d := normalizeDomain(rest)
			if validDomain(d) {
				return d, exception, true
			}
		}
		return "", false, false
	}
	if strings.HasPrefix(line, "||") {
		rest := line[2:]
		// Допускаем только ||domain^ (и $options после ^), без путей и масок.
		if i := strings.IndexByte(rest, '^'); i > 0 {
			tail := rest[i+1:]
			if tail != "" && !strings.HasPrefix(tail, "$") {
				return "", false, false
			}
			d := normalizeDomain(rest[:i])
			if validDomain(d) {
				return d, exception, true
			}
			return "", false, false
		}
		if i := strings.IndexByte(rest, '$'); i > 0 {
			d := normalizeDomain(rest[:i])
			if validDomain(d) {
				return d, exception, true
			}
		}
		return "", false, false
	}
	if strings.HasPrefix(line, "*.") {
		line = line[2:]
	}
	if strings.ContainsAny(line, " \t/^*$|#?&=") {
		return "", false, false
	}
	d := normalizeDomain(line)
	if validDomain(d) {
		return d, exception, true
	}
	return "", false, false
}

// parseAdData добавляет правила из текста списка в set.
func parseAdData(data []byte, set *domainSet) (blocked, allowed int) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
			first = false
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
			continue
		}
		d, exc, ok := parseAdLine(line)
		if !ok {
			continue
		}
		if exc {
			if _, dup := set.allow[d]; !dup {
				set.allow[d] = struct{}{}
				allowed++
			}
			continue
		}
		if _, dup := set.block[d]; !dup {
			set.block[d] = struct{}{}
			blocked++
		}
	}
	return
}

// parseEmbeddedAdSet разбирает встроенный запасной список (OISD small).
func parseEmbeddedAdSet() (*domainSet, error) {
	zr, err := gzip.NewReader(bytes.NewReader(adFallbackGZ))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	data, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	set := newDomainSet()
	parseAdData(data, set)
	if len(set.block) == 0 {
		return nil, fmt.Errorf("встроенный список пуст")
	}
	return set, nil
}

// loadAdCache читает сохранённый объединённый список.
func loadAdCache(path string) (*domainSet, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer zr.Close()
	set := newDomainSet()
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "allow:"); ok {
			if validDomain(rest) {
				set.allow[rest] = struct{}{}
			}
			continue
		}
		if validDomain(line) {
			set.block[line] = struct{}{}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, time.Time{}, err
	}
	if len(set.block) < adMinDomains {
		return nil, time.Time{}, fmt.Errorf("кэш рекламы повреждён или устарел (%d доменов)", len(set.block))
	}
	st, err := os.Stat(path)
	var mt time.Time
	if err == nil {
		mt = st.ModTime()
	}
	return set, mt, nil
}

// saveAdCache атомарно сохраняет объединённый список в gzip-файл.
func saveAdCache(path string, set *domainSet) (err error) {
	if err = os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	zw := gzip.NewWriter(f)
	bw := bufio.NewWriterSize(zw, 64*1024)
	for d := range set.block {
		if _, err = bw.WriteString(d); err != nil {
			return err
		}
		if err = bw.WriteByte('\n'); err != nil {
			return err
		}
	}
	for d := range set.allow {
		if _, err = bw.WriteString("allow:" + d + "\n"); err != nil {
			return err
		}
	}
	if err = bw.Flush(); err != nil {
		return err
	}
	if err = zw.Close(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// downloadAdSources параллельно скачивает все источники. Ошибка одного
// источника не отменяет остальные; ошибка возвращается, только если не
// скачался ни один.
func downloadAdSources() (data [][]byte, used []string, err error) {
	client := &http.Client{Timeout: adHTTPTimeout}
	type result struct {
		name string
		data []byte
		err  error
	}
	ch := make(chan result, len(defaultAdSources))
	for _, src := range defaultAdSources {
		go func(src adSource) {
			req, rerr := http.NewRequest(http.MethodGet, src.url, nil)
			if rerr != nil {
				ch <- result{name: src.name, err: rerr}
				return
			}
			req.Header.Set("User-Agent", "TRN/1.0 (adblock list updater)")
			resp, derr := client.Do(req)
			if derr != nil {
				ch <- result{name: src.name, err: derr}
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				ch <- result{name: src.name, err: fmt.Errorf("HTTP %d", resp.StatusCode)}
				return
			}
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
			if rerr != nil {
				ch <- result{name: src.name, err: rerr}
				return
			}
			ch <- result{name: src.name, data: body}
		}(src)
	}
	var errs []string
	for range defaultAdSources {
		r := <-ch
		if r.err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", r.name, r.err))
			continue
		}
		data = append(data, r.data)
		used = append(used, r.name)
	}
	if len(data) == 0 {
		return nil, nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	if len(errs) > 0 {
		log.Printf("[AdBlock] часть источников недоступна: %s", strings.Join(errs, "; "))
	}
	return data, used, nil
}

// newAdFilter создаёт фильтр и сразу загружает список: свежий кэш, иначе
// встроенный запасной список. Сетевые обновления — в StartRefresh.
func newAdFilter(cacheDir string) *Filter {
	f := &Filter{cacheDir: cacheDir}
	var set *domainSet
	cachePath := ""
	if cacheDir != "" {
		cachePath = filepath.Join(cacheDir, adCacheName)
		if c, mt, err := loadAdCache(cachePath); err == nil {
			set = c
			age := time.Since(mt)
			log.Printf("[AdBlock] список из кэша: %d доменов (возраст %s)", len(set.block), age.Round(time.Hour))
		} else if !os.IsNotExist(err) {
			log.Printf("[AdBlock] кэш не использован: %v", err)
		}
	}
	if set == nil {
		c, err := parseEmbeddedAdSet()
		if err != nil {
			log.Printf("[AdBlock] встроенный список недоступен: %v", err)
			c = newDomainSet()
		} else {
			log.Printf("[AdBlock] встроенный список: %d доменов", len(c.block))
		}
		set = c
	}
	f.ads.Store(set)
	return f
}

var (
	refreshMu     sync.Mutex // сериализует сетевые обновления между экземплярами Filter
	lastRefreshAt time.Time
)

// StartRefresh запускает однократное фоновое обновление списка из сети, если
// кэш отсутствует или устарел. Повторные попытки чаще adRetryCooldown не делаются.
func (f *Filter) StartRefresh() {
	if f == nil || !f.adBlock || f.cacheDir == "" {
		return
	}
	cachePath := filepath.Join(f.cacheDir, adCacheName)
	if st, err := os.Stat(cachePath); err == nil && time.Since(st.ModTime()) < adCacheTTL {
		return // кэш свежий
	}
	refreshMu.Lock()
	if time.Since(lastRefreshAt) < adRetryCooldown {
		refreshMu.Unlock()
		return
	}
	lastRefreshAt = time.Now()
	refreshMu.Unlock()
	go f.refresh(cachePath)
}

func (f *Filter) refresh(cachePath string) {
	start := time.Now()
	lists, used, err := downloadAdSources()
	if err != nil {
		log.Printf("[AdBlock] обновление списка не удалось (использую текущий): %v", err)
		return
	}
	set := newDomainSet()
	for _, data := range lists {
		parseAdData(data, set)
	}
	if len(set.block) < adMinDomains {
		log.Printf("[AdBlock] обновление отклонено: слишком мало доменов (%d)", len(set.block))
		return
	}
	f.ads.Store(set)
	log.Printf("[AdBlock] список обновлён: %d доменов (%s) за %s",
		len(set.block), strings.Join(used, ", "), time.Since(start).Round(time.Millisecond))
	if err := saveAdCache(cachePath, set); err != nil {
		log.Printf("[AdBlock] сохранить кэш %s: %v", cachePath, err)
	}
}

// AdBlockEnabled сообщает, включена ли блокировка рекламы в фильтре.
func (f *Filter) AdBlockEnabled() bool { return f != nil && f.adBlock }

// DomainCount возвращает число доменов в текущем списке блокировки.
func (f *Filter) DomainCount() int {
	if f == nil {
		return 0
	}
	return f.ads.Load().size()
}

// BlockedCount возвращает число заблокированных DNS-запросов с момента создания.
func (f *Filter) BlockedCount() uint64 {
	if f == nil {
		return 0
	}
	return f.blocked.Load()
}

// isBlocked проверяет домен по текущему списку.
func (f *Filter) isBlocked(domain string) bool {
	if f == nil || !f.adBlock {
		return false
	}
	return f.ads.Load().blocked(domain)
}
