//go:build linux || darwin

package main

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/javadh75/SSHepherd/internal/config"
)

func TestPatchInventoryFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPatchInventory(path, &config.Config{}); err == nil {
		t.Fatal("accepted named pipe")
	}
}
