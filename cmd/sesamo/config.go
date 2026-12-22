package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/masorange/maspassword/pkg/sesamo"
)

const (
	envKey = "SESAMO_KEY"
	envURL = "SESAMO_URL"
)

type config struct {
	URL string `json:"url"`
	Key string `json:"key"`
}

func configPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sesamo", "config.json"), nil
}

// loadConfig merges the saved login with the environment, which wins. The saved
// key is only used with the server it was saved for.
func loadConfig() (config, error) {
	var cfg config
	path, err := configPath()
	if err == nil {
		raw, readErr := os.ReadFile(path)
		if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
			return cfg, readErr
		}
		if readErr == nil {
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return cfg, fmt.Errorf("reading %s: %w", path, err)
			}
		}
	}
	if v := os.Getenv(envURL); v != "" {
		if v != cfg.URL {
			cfg.Key = ""
		}
		cfg.URL = v
	}
	if v := os.Getenv(envKey); v != "" {
		if os.Getenv(envURL) == "" {
			cfg.URL = ""
		}
		cfg.Key = v
	}
	if cfg.URL == "" {
		cfg.URL = sesamo.DefaultURL
	}
	return cfg, nil
}

func saveConfig(cfg config) (string, error) {
	path, err := configPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	// Write aside and rename: the key is never readable by others, not even
	// when an older file with looser permissions is being replaced.
	tmp, err := os.CreateTemp(filepath.Dir(path), "config-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return path, os.Rename(tmp.Name(), path)
}

func newClient() (*sesamo.Client, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	if cfg.Key == "" {
		return nil, fmt.Errorf("no integration key for %s: run `sesamo login` or set %s", cfg.URL, envKey)
	}
	return sesamo.New(cfg.URL, cfg.Key)
}
