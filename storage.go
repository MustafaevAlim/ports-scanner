package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type FileStore struct {
	path string
}

func NewFileStore(path string) *FileStore {
	return &FileStore{path: path}
}

func (s *FileStore) Load() ([]ScanFinding, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []ScanFinding{}, nil
		}
		return nil, err
	}

	var findings []ScanFinding
	if err := json.Unmarshal(raw, &findings); err != nil {
		return nil, err
	}

	return findings, nil
}

func (s *FileStore) Save(findings []ScanFinding) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}

	raw, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(s.path, raw, 0o644)
}
