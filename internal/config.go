package internal

import (
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	NodeID      uint32   `yaml:"node_id"`
	Listen      string   `yaml:"listen"`      // UDP порт для трафика
	GrpcListen  string   `yaml:"grpc_listen"` // gRPC порт
	Peers       []string `yaml:"peers"`       // gRPC-адреса известных узлов (bootstrap для узла)
	Transport   string   `yaml:"transport"`   // "udp" или "tls"
	CertFile    string   `yaml:"cert_file"`
	KeyFile     string   `yaml:"key_file"`
	Country     string   `yaml:"country"`
	City        string   `yaml:"city"`
	ExitAddr    string   `yaml:"exit_addr"`    // для Exit-узла (может быть пустым)
	MaxLoad     float64  `yaml:"max_load"`     // для балансировки
	InitialRole string   `yaml:"initial_role"` // опционально, если хотите вручную задать

	// Клиентские поля
	BootNodes   []string `yaml:"boot_nodes"`   // gRPC-адреса узлов для получения реестра
	ExitCountry string   `yaml:"exit_country"` // желаемая страна выхода
}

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
	return &cfg, nil
}