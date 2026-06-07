package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type ScanFinding struct {
	IP          string    `json:"ip"`
	Port        int       `json:"port"`
	Protocol    string    `json:"protocol"`
	Service     string    `json:"service"`
	Banner      string    `json:"banner"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

func (f ScanFinding) Key() string {
	return fmt.Sprintf("%s/%s/%d", f.IP, f.Protocol, f.Port)
}

type DiffResult struct {
	NewFindings []ScanFinding `json:"new_findings"`
	Missing     []ScanFinding `json:"missing"`
}

func MergeFirstSeen(previous, current []ScanFinding) []ScanFinding {
	prevMap := make(map[string]ScanFinding, len(previous))
	for _, finding := range previous {
		prevMap[finding.Key()] = finding
	}

	merged := make([]ScanFinding, 0, len(current))
	for _, finding := range current {
		if old, ok := prevMap[finding.Key()]; ok {
			finding.FirstSeenAt = old.FirstSeenAt
		}
		merged = append(merged, finding)
	}
	return merged
}

func DiffSnapshots(previous, current []ScanFinding) DiffResult {
	prevMap := make(map[string]ScanFinding, len(previous))
	for _, finding := range previous {
		prevMap[finding.Key()] = finding
	}

	currMap := make(map[string]ScanFinding, len(current))
	newFindings := make([]ScanFinding, 0)
	for _, finding := range current {
		currMap[finding.Key()] = finding
		if _, ok := prevMap[finding.Key()]; !ok {
			newFindings = append(newFindings, finding)
		}
	}

	missing := make([]ScanFinding, 0)
	for _, finding := range previous {
		if _, ok := currMap[finding.Key()]; !ok {
			missing = append(missing, finding)
		}
	}

	sort.Slice(newFindings, func(i, j int) bool {
		return newFindings[i].Key() < newFindings[j].Key()
	})
	sort.Slice(missing, func(i, j int) bool {
		return missing[i].Key() < missing[j].Key()
	})

	return DiffResult{
		NewFindings: newFindings,
		Missing:     missing,
	}
}

func BuildNotificationMessage(diff DiffResult, current []ScanFinding) string {
	lines := []string{
		"New open ports detected:",
	}

	for _, finding := range diff.NewFindings {
		line := fmt.Sprintf("- %s:%d/%s service=%s", finding.IP, finding.Port, finding.Protocol, finding.Service)
		if finding.Banner != "" {
			line += fmt.Sprintf(" banner=%q", TrimBanner(finding.Banner, 80))
		}
		lines = append(lines, line)
	}

	lines = append(lines, "", fmt.Sprintf("Current exposed sockets in snapshot: %d", len(current)))
	return strings.Join(lines, "\n")
}
