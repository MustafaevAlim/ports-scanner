package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	var configPath string
	flag.StringVar(&configPath, "config", "config.example.json", "path to JSON config file")
	flag.Parse()

	cfg, err := LoadConfig(configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	if err := cfg.Validate(); err != nil {
		log.Fatalf("invalid config: %v", err)
	}

	logger := log.New(os.Stdout, "[scanner] ", log.LstdFlags)
	store := NewFileStore(cfg.Storage.Path)
	notifier := NewNotifierGroup(BuildNotifiers(cfg.Notifications, logger)...)

	app := &App{
		cfg:      cfg,
		logger:   logger,
		store:    store,
		notifier: notifier,
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if cfg.Schedule.Enabled {
		if err := app.RunScheduled(ctx); err != nil && !errors.Is(err, context.Canceled) {
			logger.Fatalf("scheduled run failed: %v", err)
		}
		return
	}

	if err := app.RunOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Fatalf("scan failed: %v", err)
	}
}

type App struct {
	cfg      Config
	logger   *log.Logger
	store    *FileStore
	notifier Notifier
}

func (a *App) RunScheduled(ctx context.Context) error {
	interval, err := time.ParseDuration(a.cfg.Schedule.Interval)
	if err != nil {
		return fmt.Errorf("parse schedule interval: %w", err)
	}

	a.logger.Printf("scheduled mode enabled, interval=%s", interval)

	if err := a.RunOnce(ctx); err != nil {
		a.logger.Printf("initial run failed: %v", err)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := a.RunOnce(ctx); err != nil {
				a.logger.Printf("scheduled run failed: %v", err)
			}
		}
	}
}

func (a *App) RunOnce(ctx context.Context) error {
	a.logger.Printf("starting scan for %d target blocks", len(a.cfg.Targets))

	history, err := a.store.Load()
	if err != nil {
		return fmt.Errorf("load store: %w", err)
	}

	runner := NewMasscanRunner(a.cfg.Masscan)
	masscanResults, err := runner.Run(ctx, a.cfg.Targets)
	if err != nil {
		return fmt.Errorf("run masscan: %w", err)
	}

	a.logger.Printf("masscan discovered %d open sockets", len(masscanResults))

	prober := NewBannerProber(a.cfg.Banner, a.logger)
	observed, err := prober.ProbeAll(ctx, masscanResults)
	if err != nil {
		return fmt.Errorf("probe banners: %w", err)
	}

	diff := DiffSnapshots(history, observed)
	observed = MergeFirstSeen(history, observed)
	if err := a.store.Save(observed); err != nil {
		return fmt.Errorf("save store: %w", err)
	}

	if len(diff.NewFindings) == 0 {
		a.logger.Printf("no new exposed ports found")
		return nil
	}

	a.logger.Printf("new findings: %d", len(diff.NewFindings))
	msg := BuildNotificationMessage(diff, observed)
	if err := a.notifier.Notify(ctx, "Masscan alert", msg); err != nil {
		return fmt.Errorf("send notifications: %w", err)
	}

	return nil
}
