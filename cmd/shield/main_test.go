package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunFlags(t *testing.T) {
	example := filepath.Join("..", "..", "configs", "shield.example.yaml")
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("mode: nope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unknownRule := filepath.Join(t.TempDir(), "rule.yaml")
	if err := os.WriteFile(unknownRule, []byte("upstreams: [\"http://127.0.0.1:1\"]\nrules:\n  disabled: [XYZ-1]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"version", []string{"-version"}, 0},
		{"check example", []string{"-check", "-config", example}, 0},
		{"invalid config", []string{"-check", "-config", bad}, 1},
		{"unknown rule", []string{"-check", "-config", unknownRule}, 1},
		{"missing file", []string{"-config", filepath.Join(t.TempDir(), "missing.yaml")}, 1},
		{"bad flag", []string{"-nope"}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := run(tt.args); got != tt.want {
				t.Fatalf("run(%v) = %d, want %d", tt.args, got, tt.want)
			}
		})
	}
}
