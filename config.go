package main

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server  ServerConfig          `yaml:"server"`
	Logging LoggingConfig         `yaml:"logging"`
	Users   map[string]UserConfig `yaml:"users"`
}

type ServerConfig struct {
	Address string `yaml:"address"`
}

type LoggingConfig struct {
	Directory    string   `yaml:"directory"`
	ExtraHeaders []string `yaml:"extra_headers"`
}

type UserConfig struct {
	PasswordHash string `yaml:"password_hash"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}

	return applyDefaultsAndValidate(&cfg)
}

// LoadConfigFromEnv loads configuration from environment variables.
// PRISM_ADDRESS     - Listen address (default :8080)
// PRISM_LOG_DIR     - Log directory (default /data/logs for Docker)
// PRISM_EXTRA_HEADERS - Comma-separated list of extra headers to log
// PRISM_USERS       - Users as "user1:hash1,user2:hash2"
func LoadConfigFromEnv() (*Config, error) {
	cfg := &Config{
		Users: make(map[string]UserConfig),
	}

	cfg.Server.Address = os.Getenv("PRISM_ADDRESS")
	cfg.Logging.Directory = os.Getenv("PRISM_LOG_DIR")

	if headers := os.Getenv("PRISM_EXTRA_HEADERS"); headers != "" {
		for _, h := range strings.Split(headers, ",") {
			if h = strings.TrimSpace(h); h != "" {
				cfg.Logging.ExtraHeaders = append(cfg.Logging.ExtraHeaders, h)
			}
		}
	}

	// Parse users: "user1:hash1,user2:hash2"
	if users := os.Getenv("PRISM_USERS"); users != "" {
		for _, entry := range strings.Split(users, ",") {
			idx := strings.Index(entry, ":")
			if idx < 1 {
				return nil, fmt.Errorf("invalid PRISM_USERS entry: %q (expected user:hash)", entry)
			}
			username := entry[:idx]
			hash := entry[idx+1:]
			cfg.Users[username] = UserConfig{PasswordHash: hash}
		}
	}

	return applyDefaultsAndValidate(cfg)
}

// HasEnvConfig returns true if PRISM_USERS is set (minimum required env config)
func HasEnvConfig() bool {
	return os.Getenv("PRISM_USERS") != ""
}

func applyDefaultsAndValidate(cfg *Config) (*Config, error) {
	// Set defaults
	if cfg.Server.Address == "" {
		cfg.Server.Address = ":8080"
	}
	if cfg.Logging.Directory == "" {
		cfg.Logging.Directory = "/data/logs"
	}

	// Validate
	if len(cfg.Users) == 0 {
		return nil, fmt.Errorf("no users configured")
	}

	for username, user := range cfg.Users {
		if user.PasswordHash == "" {
			return nil, fmt.Errorf("user %q has no password_hash", username)
		}
	}

	return cfg, nil
}
