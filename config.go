package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

type Config struct {
	Targets       []string           `json:"targets"`
	Masscan       MasscanConfig      `json:"masscan"`
	Banner        BannerConfig       `json:"banner"`
	Storage       StorageConfig      `json:"storage"`
	Notifications NotificationConfig `json:"notifications"`
	Schedule      ScheduleConfig     `json:"schedule"`
	Metadata      map[string]string  `json:"metadata,omitempty"`
}

type MasscanConfig struct {
	Binary    string   `json:"binary"`
	Ports     string   `json:"ports"`
	Rate      int      `json:"rate"`
	Wait      int      `json:"wait_seconds"`
	Interface string   `json:"interface,omitempty"`
	ExtraArgs []string `json:"extra_args,omitempty"`
}

type BannerConfig struct {
	Enabled           bool `json:"enabled"`
	Concurrency       int  `json:"concurrency"`
	TimeoutSeconds    int  `json:"timeout_seconds"`
	ReadLimitBytes    int  `json:"read_limit_bytes"`
	TLSPortHeuristics bool `json:"tls_port_heuristics"`
}

type StorageConfig struct {
	Path string `json:"path"`
}

type NotificationConfig struct {
	Telegram TelegramConfig `json:"telegram"`
	Email    EmailConfig    `json:"email"`
}

type TelegramConfig struct {
	Enabled  bool   `json:"enabled"`
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

type EmailConfig struct {
	Enabled    bool     `json:"enabled"`
	SMTPHost   string   `json:"smtp_host"`
	SMTPPort   int      `json:"smtp_port"`
	Username   string   `json:"username"`
	Password   string   `json:"password"`
	From       string   `json:"from"`
	Recipients []string `json:"recipients"`
}

type ScheduleConfig struct {
	Enabled  bool   `json:"enabled"`
	Interval string `json:"interval"`
}

func LoadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode json: %w", err)
	}

	return cfg, nil
}

func (c Config) Validate() error {
	if len(c.Targets) == 0 {
		return errors.New("at least one target block is required")
	}
	if c.Masscan.Binary == "" {
		c.Masscan.Binary = "masscan"
	}
	if c.Masscan.Ports == "" {
		return errors.New("masscan.ports is required")
	}
	if c.Masscan.Rate <= 0 {
		return errors.New("masscan.rate must be greater than 0")
	}
	if c.Masscan.Wait < 0 {
		return errors.New("masscan.wait_seconds cannot be negative")
	}
	if c.Banner.Concurrency <= 0 {
		return errors.New("banner.concurrency must be greater than 0")
	}
	if c.Banner.TimeoutSeconds <= 0 {
		return errors.New("banner.timeout_seconds must be greater than 0")
	}
	if c.Banner.ReadLimitBytes <= 0 {
		return errors.New("banner.read_limit_bytes must be greater than 0")
	}
	if c.Storage.Path == "" {
		return errors.New("storage.path is required")
	}
	if c.Schedule.Enabled && c.Schedule.Interval == "" {
		return errors.New("schedule.interval is required when schedule.enabled=true")
	}
	return nil
}
