package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

type BannerProber struct {
	cfg    BannerConfig
	logger *log.Logger
}

func NewBannerProber(cfg BannerConfig, logger *log.Logger) *BannerProber {
	return &BannerProber{cfg: cfg, logger: logger}
}

func (p *BannerProber) ProbeAll(ctx context.Context, findings []ScanFinding) ([]ScanFinding, error) {
	if !p.cfg.Enabled {
		return findings, nil
	}

	in := make(chan ScanFinding)
	out := make(chan ScanFinding)
	var wg sync.WaitGroup

	for i := 0; i < p.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for finding := range in {
				out <- p.probe(ctx, finding)
			}
		}()
	}

	go func() {
		defer close(in)
		for _, finding := range findings {
			select {
			case <-ctx.Done():
				return
			case in <- finding:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(out)
	}()

	results := make([]ScanFinding, 0, len(findings))
	for finding := range out {
		results = append(results, finding)
	}

	return results, ctx.Err()
}

func (p *BannerProber) probe(ctx context.Context, finding ScanFinding) ScanFinding {
	finding.LastSeenAt = NowUTC()

	address := net.JoinHostPort(finding.IP, fmt.Sprintf("%d", finding.Port))
	timeout := time.Duration(p.cfg.TimeoutSeconds) * time.Second
	dialer := &net.Dialer{Timeout: timeout}

	var (
		conn net.Conn
		err  error
	)

	if p.cfg.TLSPortHeuristics && IsLikelyTLSPort(finding.Port) {
		conn, err = tls.DialWithDialer(dialer, "tcp", address, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         finding.IP,
		})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", address)
	}

	if err != nil {
		finding.Service = GuessService(finding.Port, "")
		return finding
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	p.writeProbe(conn, finding.Port)
	banner := p.readBanner(conn)

	finding.Banner = banner
	finding.Service = GuessService(finding.Port, banner)
	return finding
}

func (p *BannerProber) writeProbe(conn net.Conn, port int) {
	probe := ProbePayload(port)
	if probe == "" {
		return
	}
	if _, err := io.WriteString(conn, probe); err != nil && p.logger != nil {
		p.logger.Printf("probe write failed: %v", err)
	}
}

func (p *BannerProber) readBanner(conn net.Conn) string {
	reader := bufio.NewReader(io.LimitReader(conn, int64(p.cfg.ReadLimitBytes)))
	data, _ := reader.ReadString('\n')
	if data == "" {
		buf := make([]byte, p.cfg.ReadLimitBytes)
		n, _ := reader.Read(buf)
		data = string(buf[:n])
	}
	return sanitizeBanner(data)
}

func ProbePayload(port int) string {
	switch port {
	case 21:
		return "\r\n"
	case 22:
		return "\r\n"
	case 25, 587:
		return "EHLO scanner.local\r\n"
	case 80, 8080, 8000, 8888:
		return "HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"
	case 110:
		return "CAPA\r\n"
	case 143:
		return "A1 CAPABILITY\r\n"
	case 443, 8443:
		return "HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"
	case 6379:
		return "PING\r\n"
	default:
		return "\r\n"
	}
}

func GuessService(port int, banner string) string {
	lower := strings.ToLower(banner)
	switch {
	case strings.Contains(lower, "ssh-"):
		return "ssh"
	case strings.Contains(lower, "smtp"):
		return "smtp"
	case strings.Contains(lower, "http/"):
		return "http"
	case strings.Contains(lower, "redis"):
		return "redis"
	case strings.Contains(lower, "imap"):
		return "imap"
	case strings.Contains(lower, "pop3"):
		return "pop3"
	case strings.Contains(lower, "mysql"):
		return "mysql"
	case strings.Contains(lower, "rdp"):
		return "rdp"
	}

	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 25, 465, 587:
		return "smtp"
	case 53:
		return "dns"
	case 80, 8000, 8080, 8888:
		return "http"
	case 110:
		return "pop3"
	case 143:
		return "imap"
	case 443, 8443:
		return "https"
	case 3306:
		return "mysql"
	case 3389:
		return "rdp"
	case 5432:
		return "postgres"
	case 6379:
		return "redis"
	case 27017:
		return "mongodb"
	default:
		return "unknown"
	}
}

func IsLikelyTLSPort(port int) bool {
	switch port {
	case 443, 465, 563, 636, 8443, 9443:
		return true
	default:
		return false
	}
}

func sanitizeBanner(value string) string {
	value = strings.ReplaceAll(value, "\x00", "")
	value = strings.TrimSpace(value)
	return value
}

func TrimBanner(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "..."
}
