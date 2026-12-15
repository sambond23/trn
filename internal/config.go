package internal

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	NodeID      uint32   `yaml:"node_id"`      // 0 = автогенерация
	Listen      string   `yaml:"listen"`       // bind-адрес для трафика (деф. ":4433")
	PublicAddr  string   `yaml:"public_addr"`  // публичный "ip:порт_трафика" для анонса (за NAT)
	GrpcListen  string   `yaml:"grpc_listen"`  // bind-адрес gRPC (деф. ":50051")
	SeedDomain  string   `yaml:"seed_domain"`  // домен seed-узлов (A/AAAA-записи = адреса узлов)
	SeedPort    int      `yaml:"seed_port"`    // gRPC-порт seed-узлов (деф. 50051)
	Transport   string   `yaml:"transport"`    // "udp" или "tls"
	CertFile    string   `yaml:"cert_file"`
	KeyFile     string   `yaml:"key_file"`
	Country     string   `yaml:"country"`
	City        string   `yaml:"city"`
	ExitAddr    string   `yaml:"exit_addr"`    // для Exit-узла (может быть пустым)
	MaxLoad     float64  `yaml:"max_load"`     // для балансировки
	InitialRole string   `yaml:"initial_role"` // опционально, если хотите вручную задать
	KeyRotation string   `yaml:"key_rotation"` // период ротации ключей узла (напр. "24h", "0" — выключить)

	// Клиентские поля
	BootNodes   []string `yaml:"boot_nodes"`   // gRPC-адреса (или домены) узлов для получения реестра
	ExitCountry string   `yaml:"exit_country"` // желаемая страна выхода

	keyRotation    time.Duration // разобранный key_rotation
	grpcPublicAddr string        // gRPC-адрес для анонса в реестре
}

const (
	defaultKeyRotation = 24 * time.Hour
	minKeyRotation     = time.Minute
	DefaultSeedPort    = 50051
	defaultListen      = ":4433"
	defaultGrpcListen  = ":50051"
)

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.Transport == "" {
		cfg.Transport = "udp"
	}
	if cfg.MaxLoad == 0 {
		cfg.MaxLoad = 0.8
	}
	if cfg.Listen == "" {
		cfg.Listen = defaultListen
	}
	if cfg.GrpcListen == "" {
		cfg.GrpcListen = defaultGrpcListen
	}
	if cfg.SeedPort <= 0 {
		cfg.SeedPort = DefaultSeedPort
	}
	if cfg.PublicAddr == "" {
		cfg.PublicAddr = detectPublicAddr(cfg.Listen)
	}
	cfg.grpcPublicAddr = detectGrpcPublicAddr(&cfg)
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
	if isWildcardHost(hostPart(cfg.PublicAddr)) {
		log.Printf("[Config] warning: public address %q is not reachable from outside; set public_addr explicitly when behind NAT", cfg.PublicAddr)
	}
	return &cfg, nil
}

// detectPublicAddr — публичный адрес трафика: явный public_addr или
// auto-detected локальный IP с портом из listen (bind-адрес может быть wildcard).
func detectPublicAddr(listen string) string {
	if !isWildcardHost(hostPart(listen)) {
		return listen // bind уже на конкретном адресе
	}
	ip := detectLocalIP()
	if ip == "" {
		return listen
	}
	return net.JoinHostPort(ip, portPart(listen, "4433"))
}

// detectGrpcPublicAddr — gRPC-адрес для анонса: хост из public_addr
// (или auto-detected) и порт из grpc_listen.
func detectGrpcPublicAddr(cfg *Config) string {
	host := hostPart(cfg.PublicAddr)
	if host == "" || isWildcardHost(host) {
		if ip := detectLocalIP(); ip != "" {
			host = ip
		} else {
			host = hostPart(cfg.GrpcListen)
		}
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, portPart(cfg.GrpcListen, strconv.Itoa(DefaultSeedPort)))
}

func hostPart(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return host
}

func portPart(addr, def string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return def
	}
	return port
}

func isWildcardHost(host string) bool {
	return host == "" || host == "0.0.0.0" || host == "::" || host == "[::]"
}

// detectLocalIP — локальный IP, через который узел выходит в сеть
// (UDP connect пакет не отправляет; за NAT вернёт внутренний адрес —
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