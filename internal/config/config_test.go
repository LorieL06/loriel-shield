package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadExample(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "configs", "shield.example.yaml"))
	if err != nil {
		t.Fatalf("example config must load: %v", err)
	}
	if cfg.Mode != ModeBlock {
		t.Errorf("mode = %q", cfg.Mode)
	}
	if cfg.RateLimit.IdleTTL.Duration != 10*time.Minute {
		t.Errorf("idle_ttl = %v", cfg.RateLimit.IdleTTL)
	}
	if len(cfg.PathRules) != 2 || cfg.PathRules[0].ID != "admin-private" {
		t.Errorf("path rules not parsed: %+v", cfg.PathRules)
	}
	if len(cfg.Rules.Custom) != 1 {
		t.Errorf("custom rules not parsed: %+v", cfg.Rules.Custom)
	}
}

func TestDefaultsApplyForMissingFields(t *testing.T) {
	cfg, err := Parse(strings.NewReader("upstreams: [\"http://127.0.0.1:3000\"]\n"))
	if err != nil {
		t.Fatalf("minimal config must load: %v", err)
	}
	def := Default()
	if cfg.Listen != def.Listen || cfg.Limits != def.Limits || !cfg.Headers.RemoveServer {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if cfg.Timeouts.ReadHeader.Duration != 5*time.Second {
		t.Fatalf("read_header default = %v", cfg.Timeouts.ReadHeader)
	}
}

func TestOverrideBoolDefault(t *testing.T) {
	cfg, err := Parse(strings.NewReader("upstreams: [\"http://a:1\"]\nheaders:\n  remove_server: false\nrate_limit:\n  enabled: false\n  requests_per_second: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Headers.RemoveServer || cfg.RateLimit.Enabled {
		t.Fatal("explicit false must override defaults")
	}
}

func TestValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"no upstream", "mode: block\n", "at least one upstream"},
		{"bad scheme", "upstreams: [\"ftp://x\"]\n", "scheme must be http or https"},
		{"duplicate upstream", "upstreams: [\"http://a:1\", \"http://a:1\"]\n", "duplicate upstream"},
		{"bad mode", "upstreams: [\"http://a:1\"]\nmode: panic\n", "mode: must be"},
		{"bad cidr", "upstreams: [\"http://a:1\"]\ntrusted_proxies: [\"10.0.0.0/40\"]\n", "trusted_proxies"},
		{"lowercase method", "upstreams: [\"http://a:1\"]\nallowed_methods: [get]\n", "uppercase method"},
		{"bad duration", "upstreams: [\"http://a:1\"]\ntimeouts:\n  read: soon\n", "invalid duration"},
		{"numeric duration", "upstreams: [\"http://a:1\"]\ntimeouts:\n  read: [1]\n", "duration must be a string"},
		{"unknown field", "upstreams: [\"http://a:1\"]\nlisten_port: 80\n", "listen_port"},
		{"timeout vs interval", "upstreams: [\"http://a:1\"]\nhealth_check:\n  interval: 1s\n  timeout: 2s\n", "shorter than the interval"},
		{"bad regex", "upstreams: [\"http://a:1\"]\nrules:\n  custom:\n    - id: X1\n      targets: [path]\n      pattern: \"(\"\n", "does not compile"},
		{"bad target", "upstreams: [\"http://a:1\"]\nrules:\n  custom:\n    - id: X1\n      targets: [cookie]\n      pattern: a\n", "unknown target"},
		{"path rule action", "upstreams: [\"http://a:1\"]\npath_rules:\n  - id: p1\n    prefix: /x\n    action: allow\n", "deny or skip_inspection"},
		{"path rule prefix", "upstreams: [\"http://a:1\"]\npath_rules:\n  - id: p1\n    prefix: x\n    action: deny\n", "prefix must start with /"},
		{"allow_from on skip", "upstreams: [\"http://a:1\"]\npath_rules:\n  - id: p1\n    prefix: /x\n    action: skip_inspection\n    allow_from: [1.1.1.1]\n", "allow_from only works"},
		{"rate limit", "upstreams: [\"http://a:1\"]\nrate_limit:\n  burst: 0\n", "burst must be at least 1"},
		{"tls half", "upstreams: [\"http://a:1\"]\ntls:\n  cert_file: a.pem\n", "set together"},
		{"admin same", "upstreams: [\"http://a:1\"]\nlisten: \":8080\"\nadmin_listen: \":8080\"\n", "must differ"},
		{"frame options", "upstreams: [\"http://a:1\"]\nheaders:\n  frame_options: ALLOW\n", "frame_options"},
		{"log level", "upstreams: [\"http://a:1\"]\nlog:\n  level: loud\n", "log.level"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestAllErrorsReportedTogether(t *testing.T) {
	_, err := Parse(strings.NewReader("mode: x\nlimits:\n  max_headers: 0\n"))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"upstream", "mode", "max_headers"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestEmptyFileFailsValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "upstream") {
		t.Fatalf("expected upstream error, got %v", err)
	}
}

func TestSlogLevel(t *testing.T) {
	for in, want := range map[string]string{"debug": "DEBUG", "warn": "WARN", "error": "ERROR", "info": "INFO", "": "INFO"} {
		if got := (Log{Level: in}).SlogLevel().String(); got != want {
			t.Errorf("%q -> %s, want %s", in, got, want)
		}
	}
}

func TestTLSEnabled(t *testing.T) {
	if (TLS{}).Enabled() {
		t.Fatal("empty tls must be disabled")
	}
	if !(TLS{CertFile: "a", KeyFile: "b"}).Enabled() {
		t.Fatal("tls with both files must be enabled")
	}
}
