package main

import "testing"

func TestDiffSnapshotsDetectsNewFindings(t *testing.T) {
	prev := []ScanFinding{
		{IP: "192.0.2.10", Port: 22, Protocol: "tcp"},
	}
	curr := []ScanFinding{
		{IP: "192.0.2.10", Port: 22, Protocol: "tcp"},
		{IP: "192.0.2.10", Port: 443, Protocol: "tcp"},
	}

	diff := DiffSnapshots(prev, curr)
	if len(diff.NewFindings) != 1 {
		t.Fatalf("expected 1 new finding, got %d", len(diff.NewFindings))
	}
	if diff.NewFindings[0].Port != 443 {
		t.Fatalf("expected new port 443, got %d", diff.NewFindings[0].Port)
	}
}
