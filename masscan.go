package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type MasscanRunner struct {
	cfg MasscanConfig
}

func NewMasscanRunner(cfg MasscanConfig) *MasscanRunner {
	if cfg.Binary == "" {
		cfg.Binary = "masscan"
	}
	return &MasscanRunner{cfg: cfg}
}

type masscanJSONLine struct {
	IP    string `json:"ip"`
	Ports []struct {
		Port   int    `json:"port"`
		Proto  string `json:"proto"`
		Status string `json:"status"`
	} `json:"ports"`
}

func (r *MasscanRunner) Run(ctx context.Context, targets []string) ([]ScanFinding, error) {
	tmpFile := filepath.Join(os.TempDir(), "masscan-output.json")
	args := []string{
		"--wait", fmt.Sprintf("%d", r.cfg.Wait),
		"--rate", fmt.Sprintf("%d", r.cfg.Rate),
		"-p", r.cfg.Ports,
		"-oJ", tmpFile,
	}

	if r.cfg.Interface != "" {
		args = append(args, "--adapter", r.cfg.Interface)
	}
	args = append(args, r.cfg.ExtraArgs...)
	args = append(args, targets...)

	cmd := exec.CommandContext(ctx, r.cfg.Binary, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("masscan execution failed: %w: %s", err, strings.TrimSpace(string(output)))
	}

	return parseMasscanFile(tmpFile)
}

func parseMasscanFile(path string) ([]ScanFinding, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	findings := make([]ScanFinding, 0)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "]") {
			continue
		}
		line = strings.TrimSuffix(line, ",")

		var item masscanJSONLine
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			return nil, fmt.Errorf("parse masscan line: %w", err)
		}
		if net.ParseIP(item.IP) == nil {
			continue
		}

		for _, port := range item.Ports {
			if !strings.EqualFold(port.Status, "open") {
				continue
			}
			now := NowUTC()
			findings = append(findings, ScanFinding{
				IP:          item.IP,
				Port:        port.Port,
				Protocol:    port.Proto,
				Service:     "unknown",
				FirstSeenAt: now,
				LastSeenAt:  now,
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return findings, nil
}
