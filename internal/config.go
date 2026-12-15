package internal

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	NodeID      uint32   `yaml:"node_id"`
	Listen      string   `yaml:"listen"`       // адрес bind для трафика
	PublicAddr  string   `yaml:"public_addr"`  // адрес для анонса в реестре (если узел за NAT)
	GrpcListen  string   `yaml:"grpc_listen"`  // gRPC порт
	Peers       []string `yaml:"peers"`        // gRPC-адреса известных узлов (bootstrap для узла)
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
	BootNodes   []string `yaml:"boot_nodes"`   // gRPC-адреса узлов для получения реестра
	ExitCountry string   `yaml:"exit_country"` // желаемая страна выхода

	keyRotation time.Duration // разобранный key_rotation
}

const (
	defaultKeyRotation = 24 * time.Hour
	minKeyRotation     = time.Minute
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
	if cfg.PublicAddr == "" {
		cfg.PublicAddr = cfg.Listen
	}
	cfg.keyRotation = defaultKeyRotation
	if cfg.KeyRotation != "" {
		d, err := time.ParseDuration(cfg.KeyRotation)
		if err != nil {
			return nil, fmt.Errorf("invalid key_rotation %q: %w", cfg.KeyRotation, err)
		}
		if d != 0 && d < minKeyRotation {
			return nil, fmt.Errorf("key_rotation %s is too small (minimum %s)", d, minKeyRotation)
		}
		cfg.keyRotation = d // 0 выключает ротацию
	}
	return &cfg, nil
}