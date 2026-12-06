package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/javadh75/SSHepherd/internal/config"
)

const patchInventoryLimit = 1 << 20

func readPatchInventory(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("patch inventory path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat patch inventory %.120q: %w", path, fileErrorCause(err))
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("patch inventory must be a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|patchInventoryOpenFlags, 0) // #nosec G304 -- operator-selected local inventory.
	if err != nil {
		return nil, fmt.Errorf("open patch inventory %.120q: %w", path, fileErrorCause(err))
	}
	defer func() { _ = f.Close() }()
	info, err = f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened patch inventory: %w", fileErrorCause(err))
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("patch inventory must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, patchInventoryLimit+1))
	if err != nil {
		return nil, fmt.Errorf("read patch inventory %.120q: %w", path, fileErrorCause(err))
	}

	return data, nil
}

func loadPatchInventory(path string, cfg *config.Config) (map[string]map[string]string, error) {
	data, err := readPatchInventory(path)
	if err != nil {
		return nil, err
	}
	return decodePatchInventory(data, cfg)
}

func decodePatchInventory(data []byte, cfg *config.Config) (map[string]map[string]string, error) {
	if len(data) > patchInventoryLimit {
		return nil, errors.New("patch inventory exceeds 1 MiB")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("patch inventory contains invalid UTF-8")
	}

	states := make(map[string]map[string]string, len(cfg.Servers))
	for _, s := range cfg.Servers {
		states[s.Name] = map[string]string{"CVE-2026-123158": "unknown", "CVE-2026-110928": "unknown"}
	}
	d := json.NewDecoder(bytes.NewReader(data))
	err := readPatchObject(d, func(server string) error {
		hostStates, ok := states[server]
		if !ok {
			return fmt.Errorf("unknown patch inventory server %.80q", server)
		}
		return readPatchObject(d, func(id string) error {
			if _, known := hostStates[id]; !known {
				return fmt.Errorf("unknown patch inventory advisory %.80q for %.80q", id, server)
			}
			token, tokenErr := d.Token()
			state, isString := token.(string)
			if tokenErr != nil || !isString {
				return fmt.Errorf("expected a patch state string for %.80q on %.80q", id, server)
			}
			switch state {
			case "patched", "affected", "unknown", "not_applicable":
				hostStates[id] = state
				return nil
			default:
				return fmt.Errorf("invalid patch state %.80q for %.80q on %.80q", state, id, server)
			}
		})
	})
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after patch inventory")
	}
	return states, nil
}

// Unwrap the path so only the explicitly quoted filename enters the diagnostic.
func fileErrorCause(err error) error {
	var e *os.PathError
	if errors.As(err, &e) {
		return e.Err
	}
	return err
}

func readPatchObject(d *json.Decoder, readValue func(string) error) error {
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return fmt.Errorf("expected patch inventory object at byte %d", d.InputOffset())
	}
	seen := make(map[string]bool)
	for d.More() {
		token, err = d.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return fmt.Errorf("invalid patch inventory field at byte %d", d.InputOffset())
		}
		if seen[name] {
			return fmt.Errorf("duplicate patch inventory field %.80q", name)
		}
		seen[name] = true
		if err = readValue(name); err != nil {
			return err
		}
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') {
		return fmt.Errorf("invalid patch inventory object at byte %d", d.InputOffset())
	}
	return nil
}
