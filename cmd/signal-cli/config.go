package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func configFiles() []string {
	files := []string{"/etc/signal-cli/config.json"}
	if path := os.Getenv("SIGNAL_CLI_CONFIG"); path != "" {
		return append(files, path)
	}
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return files
		}
		dir = filepath.Join(home, ".config")
	}
	return append(files, filepath.Join(dir, "signal-cli", "config.json"))
}

// Resolve global defaults in the same order as signal-cli's ConfigLoader.
// An explicit command-line option always wins, including the config alias.
func applyConfig(g options, files []string) error {
	merged := map[string]json.RawMessage{}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read config: %w", err)
		}
		if err = json.Unmarshal(data, &merged); err != nil || merged == nil {
			return fmt.Errorf("invalid configuration object in %s", path)
		}
	}
	if len(merged) == 0 {
		return nil
	}
	for _, name := range []string{"account", "data-dir", "log-file", "output", "service-environment", "trust-new-identities", "tls-proxy", "disable-send-log", "scrub-log", "verbose"} {
		key := camel(name)
		raw, ok := merged[key]
		if !ok || string(raw) == "null" || g.has(name) || name == "data-dir" && g.has("config") {
			continue
		}
		var value string
		switch name {
		case "verbose":
			var v int
			if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
				return fmt.Errorf("invalid config option %s", key)
			}
			if v == 0 {
				continue
			}
			value = "true"
		case "disable-send-log", "scrub-log":
			var v bool
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("invalid config option %s", key)
			}
			if !v {
				continue
			}
			value = "true"
		default:
			if err := json.Unmarshal(raw, &value); err != nil {
				return fmt.Errorf("invalid config option %s", key)
			}
			if name == "output" || name == "service-environment" || name == "trust-new-identities" {
				value = strings.ToLower(strings.TrimSpace(value))
				switch strings.NewReplacer("_", "", "-", "", " ", "").Replace(value) {
				case "plaintext":
					value = "plain-text"
				case "onfirstuse":
					value = "on-first-use"
				}
			}
		}
		g[name] = []string{value}
	}
	return nil
}
