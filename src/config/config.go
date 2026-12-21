package config

import (
	"errors"
	"os"

	"go.yaml.in/yaml/v4"
)

type Configuration struct {
	Server    ServerConfiguration    `yaml:"server" validate:"required"`
	Cors      CorsConfiguration      `yaml:"cors"`
	Security  SecurityConfiguration  `yaml:"security" validate:"required"`
	Whitelist WhitelistConfiguration `yaml:"whitelist" validate:"required"`
	APIKeys   []APIKeyConfiguration  `yaml:"api_keys" validate:"required"`
}

type ServerConfiguration struct {
	TrustedProxies []string `yaml:"trusted_proxies" validate:"required"`
}

type CorsConfiguration struct {
	AllowedOrigin string `yaml:"allowed_origin"`
}

type SecurityConfiguration struct {
	AlwaysAllowedIPs    []string               `yaml:"always_allowed_ips"`
	ExcludedPaths       []string               `yaml:"excluded_paths"`
	ExcludedPathsByHost map[string][]string    `yaml:"excluded_paths_by_host"`
	KnockRateLimit      KnockRateLimitSettings `yaml:"knock_rate_limit"`
}

type KnockRateLimitSettings struct {
	Rate  float64 `yaml:"rate"`
	Burst int     `yaml:"burst"`
}

type WhitelistConfiguration struct {
	StoragePath            string `yaml:"storage_path"`
	CleanupIntervalSeconds int64  `yaml:"cleanup_interval_seconds"`
}

type APIKeyConfiguration struct {
	Name                 string `yaml:"name"`
	Key                  string `yaml:"key"`
	MaxTTL               int    `yaml:"max_ttl"`
	AllowRemoteWhitelist bool   `yaml:"allow_remote_whitelist"`
	AllowAdminWhitelist  bool   `yaml:"allow_admin_whitelist"`
}

func LoadConfiguration(path string) (*Configuration, error) {
	// Define default values
	config := Configuration{
		Security: SecurityConfiguration{
			KnockRateLimit: KnockRateLimitSettings{
				Rate:  10,
				Burst: 20,
			},
		},
		Whitelist: WhitelistConfiguration{
			StoragePath:            "whitelist.db",
			CleanupIntervalSeconds: 60,
		},
	}
	rawConfig, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	err = yaml.Load(rawConfig, &config)
	if err != nil {
		return nil, err
	}

	// TODO add validation
	if len(config.APIKeys) == 0 {
		return nil, errors.New("No configured API Keys")
	}

	return &config, nil
}

func (c *Configuration) GetAPIKeyConfiguration(apikey string) *APIKeyConfiguration {
	for _, apiKeyConfig := range c.APIKeys {
		if apiKeyConfig.Key == apikey {
			return &apiKeyConfig
		}
	}
	return nil
}
