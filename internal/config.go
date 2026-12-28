package internal

import (
	"fmt"
	"net"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"trn/internal/tunnel"
)

type Config struct {
	NodeID        uint32  `yaml:"node_id"`        // 0 = автогенерация
	Listen        string  `yaml:"listen"`         // фиксированный bind для трафика; пусто = свободный порт от ОС
	GrpcListen    string  `yaml:"grpc_listen"`    // фиксированный bind для gRPC; пусто = свободный порт от ОС
	PublicAddr    string  `yaml:"public_addr"`    // хост для анонса в реестре; пусто = IP этой машины
	BootstrapPort int     `yaml:"bootstrap_port"` // встречный порт сети на машине (деф. 50051)
	SeedDomain    string  `yaml:"seed_domain"`    // внешние seed-узлы: домен или список "host:port"
	SeedPort      int     `yaml:"seed_port"`      // gRPC-порт seed-узлов (деф. 50051)
	BridgePort    *int    `yaml:"bridge_port"`    // WebSocket-мост для браузеров на 127.0.0.1 (деф. 8765; 0 — выключить)
	BridgeToken   string  `yaml:"bridge_token"`   // токен доступа к мосту (пусто = без токена)
	Transport     string  `yaml:"transport"`      // "udp" или "tls" (между узлами)
	CertFile      string  `yaml:"cert_file"`      // фиксированный TLS-сертификат (опционально)
	KeyFile       string  `yaml:"key_file"`
	Country       string  `yaml:"country"`
	City          string  `yaml:"city"`
	ExitAddr      string  `yaml:"exit_addr"` // целевой адрес для Exit-узла; пусто = демо-режим
	MaxLoad       float64 `yaml:"max_load"`
	Verbose       bool    `yaml:"verbose"` // логировать каждый пакет (отладка; в проде выкл — забивает диск)

	// IP-in-TRN туннель (VPN): exit-сторона — TUN + NAT в интернет.
	TunnelExit  bool   `yaml:"tunnel_exit"`  // этот узел обслуживает IP-туннель (TUN+NAT, требует root)
	TunnelTun   string `yaml:"tunnel_tun"`   // имя TUN-интерфейса (деф. trn0)
	TunnelCIDR  string `yaml:"tunnel_cidr"`  // подсеть шлюза (деф. tunnel.DefaultCIDR = 10.200.0.1/24)
	TunnelExt   string `yaml:"tunnel_ext"`   // внешний интерфейс NAT (пусто = по default route)
	InitialRole string `yaml:"-"` // deprecated: роли теперь жёстко по позиции подузла (entry/mid/exit)
	KeyRotation string `yaml:"key_rotation"` // период ротации ключей ("24h", "0" — выключить)

	// SubnodeIndex — позиция подузла в процессе (0..2). Устанавливается
	// из runNodeMode при запуске 3 подузлов в одном процессе (не из yaml).
	// Подузлы 1+ получают роль жёстко по позиции (entry/mid/exit).
	SubnodeIndex int `yaml:"-"`

	// Клиентские поля
	BootNodes   []string `yaml:"boot_nodes"`   // якоря для получения реестра (IP/домен, порт или host:port)
	ExitCountry string   `yaml:"exit_country"` // желаемая страна выхода
	EntryCountry string  `yaml:"entry_country"` // желаемая страна entry-узла (пусто = любая)

	// RegistryRefresh — период обновления реестра на клиенте (0 = только
	// при Connect/сессии). Нужен мобильным клиентам: без фонового refresh
	// LastSeen узлов протухает (30с) и GetNodes вернёт пустой список стран.
	RegistryRefresh time.Duration `yaml:"-"`

	keyRotation time.Duration
}

const (
	defaultKeyRotation   = 24 * time.Hour
	minKeyRotation       = time.Minute
	DefaultSeedPort      = 50051
	DefaultBootstrapPort = 50051
	DefaultBridgePort    = 8765
)

// LoadConfig загружает конфиг из файла; путь "" — только значения
// по умолчанию (zero-config запуск).
func LoadConfig(path string) (*Config, error) {
	var cfg Config
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, err
		}
	}
	if cfg.Transport == "" {
		cfg.Transport = "udp"
	}
	if cfg.MaxLoad == 0 {
		cfg.MaxLoad = 0.8
	}
	if cfg.SeedPort <= 0 {
		cfg.SeedPort = DefaultSeedPort
	}
	if cfg.BootstrapPort <= 0 {
		cfg.BootstrapPort = DefaultBootstrapPort
	}
	if cfg.TunnelTun == "" {
		cfg.TunnelTun = "trn0"
	}
	if cfg.TunnelCIDR == "" {
		cfg.TunnelCIDR = tunnel.DefaultCIDR
	}
	if cfg.BridgePort == nil {
		p := DefaultBridgePort
		cfg.BridgePort = &p
	}
	if *cfg.BridgePort < 0 {
		*cfg.BridgePort = 0
	}
	if cfg.KeyRotation != "" {
		d, err := time.ParseDuration(cfg.KeyRotation)
		if err != nil {
			return nil, fmt.Errorf("invalid key_rotation %q: %w", cfg.KeyRotation, err)
		}
		if d != 0 && d < minKeyRotation {
			return nil, fmt.Errorf("key_rotation %s is too small (minimum %s)", d, minKeyRotation)
		}
		cfg.keyRotation = d // 0 выключает ротацию
	} else {
		cfg.keyRotation = defaultKeyRotation
	}
	return &cfg, nil
}

// advertisedHost — хост для анонса в реестре: явный public_addr,
// либо конкретный хост bind-адреса, либо IP этой машины (auto-detected),
// либо loopback.
func advertisedHost(publicAddr, listen string) string {
	if h := hostPart(publicAddr); h != "" && !isWildcardHost(h) {
		return h
	}
	if h := hostPart(listen); h != "" && !isWildcardHost(h) {
		return h
	}
	if ip := detectLocalIP(); ip != "" {
		return ip
	}
	return "127.0.0.1"
}

func hostPart(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return host
}

func isWildcardHost(host string) bool {
	return host == "" || host == "0.0.0.0" || host == "::" || host == "[::]"
}

// unreachableFromInternet возвращает true, если анонсируемый хост — IP из
// диапазонов, которые снаружи недостижимы: loopback, unspecified, link-local,
// приватные (RFC1918/IPv6 ULA) и carrier-grade NAT (100.64.0.0/10). Это
// типичный признак машины за NAT без проброса портов: в реестре появится
// запись, до которой другие узлы не достучатся. Для хостнейма (не IP)
// вернёт false — judgement невозможен.
func unreachableFromInternet(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true // carrier-grade NAT 100.64.0.0/10
	}
	return false
}

// detectLocalIP — IP этой машины, через который она выходит в сеть
// (UDP connect пакет не отправляет; за NAT вернётся внутренний адрес —
// для публичного доступа задайте public_addr вручную).
func detectLocalIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return ""
	}
	defer conn.Close()
	if udpAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return udpAddr.IP.String()
	}
	return ""
}
