package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Config is stored as JSON in <home>/config.json, written by `pcap-agent configure` (the installer
// runs it). On Windows the home folder is restricted to SYSTEM and Administrators
// (see restrictHomeACL), so ordinary users cannot change the IDs or read the upload key.
type Config struct {
	ServerURL  string `json:"server_url"`
	UserID     string `json:"user_id"`     // folder on the server: <user_id>/comp/<computer_id>/
	ComputerID string `json:"computer_id"` //
	UploadKey  string `json:"upload_key"`  // optional shared key the server may require (X-Upload-Key)

	// "auto" = the interface that carries the default route; otherwise a name or description
	// from `pcap-agent list-interfaces` (a unique part of it is enough, e.g. "Wi-Fi").
	Interface          string `json:"interface"`
	IntervalSeconds    int    `json:"interval_seconds"`     // length of each capture file
	UploadEverySeconds int    `json:"upload_every_seconds"` // how often closed files are uploaded
	MaxFiles           int    `json:"max_files"`            // closed files kept locally while offline (0 = no limit)
	Promiscuous        bool   `json:"promiscuous"`
}

func defaultConfig() Config {
	return Config{Interface: "auto", IntervalSeconds: 15, UploadEverySeconds: 15, MaxFiles: 100}
}

// agentHome is where config, captures and logs live.
func agentHome(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if v := os.Getenv("PCAP_AGENT_HOME"); v != "" {
		return v
	}
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "PcapAgent")
	}
	return "/var/lib/pcap-agent"
}

func configPath(home string) string  { return filepath.Join(home, "config.json") }
func capturesDir(home string) string { return filepath.Join(home, "captures") }

func loadConfig(home string) (Config, error) {
	cfg := defaultConfig()
	b, err := os.ReadFile(configPath(home))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, fmt.Errorf("not set up yet: %s does not exist (run `pcap-agent configure`)", configPath(home))
		}
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("%s is not valid JSON: %w", configPath(home), err)
	}
	return cfg, cfg.validate()
}

func (c *Config) validate() error {
	if c.ServerURL == "" || c.UserID == "" || c.ComputerID == "" {
		return errors.New("config is missing server_url, user_id or computer_id (run `pcap-agent configure`)")
	}
	if err := checkID("User ID", c.UserID); err != nil {
		return err
	}
	if err := checkID("Computer ID", c.ComputerID); err != nil {
		return err
	}
	if err := checkServerURL(c.ServerURL); err != nil {
		return err
	}
	if c.IntervalSeconds < 5 {
		c.IntervalSeconds = 5
	}
	if c.UploadEverySeconds < 5 {
		c.UploadEverySeconds = 5
	}
	if c.MaxFiles < 0 {
		c.MaxFiles = 0
	}
	if c.Interface == "" {
		c.Interface = "auto"
	}
	return nil
}

func saveConfig(home string, cfg Config) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	restrictHomeACL(home)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	tmp := configPath(home) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, configPath(home))
}

// checkServerURL accepts http:// and https:// addresses (this is a test project: plain http is fine).
func checkServerURL(raw string) error {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("server URL %q must look like http://192.168.1.50:8080", raw)
	}
	return nil
}

// IDs become folder names on the server, so only letters, digits, '.', '_' and '-' are allowed.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func checkID(what, v string) error {
	if !idPattern.MatchString(v) || v == "." || v == ".." {
		return fmt.Errorf("%s %q may only contain letters, digits, '.', '_' and '-' (1-64 characters)", what, v)
	}
	return nil
}
