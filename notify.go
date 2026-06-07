package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

type Notifier interface {
	Notify(ctx context.Context, subject, body string) error
}

type NotifierGroup struct {
	notifiers []Notifier
}

func NewNotifierGroup(notifiers ...Notifier) Notifier {
	return NotifierGroup{notifiers: notifiers}
}

func (g NotifierGroup) Notify(ctx context.Context, subject, body string) error {
	for _, notifier := range g.notifiers {
		if err := notifier.Notify(ctx, subject, body); err != nil {
			return err
		}
	}
	return nil
}

type TelegramNotifier struct {
	client   *http.Client
	botToken string
	chatID   string
}

func (t TelegramNotifier) Notify(ctx context.Context, _, body string) error {
	payload := map[string]string{
		"chat_id": t.chatID,
		"text":    body,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", t.botToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned status %s", resp.Status)
	}
	return nil
}

type EmailNotifier struct {
	cfg EmailConfig
}

func (e EmailNotifier) Notify(_ context.Context, subject, body string) error {
	addr := fmt.Sprintf("%s:%d", e.cfg.SMTPHost, e.cfg.SMTPPort)
	auth := smtp.PlainAuth("", e.cfg.Username, e.cfg.Password, e.cfg.SMTPHost)
	msg := strings.Join([]string{
		fmt.Sprintf("From: %s", e.cfg.From),
		fmt.Sprintf("To: %s", strings.Join(e.cfg.Recipients, ",")),
		fmt.Sprintf("Subject: %s", subject),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
	}, "\r\n")
	return smtp.SendMail(addr, auth, e.cfg.From, e.cfg.Recipients, []byte(msg))
}

type LogNotifier struct {
	logger *log.Logger
}

func (l LogNotifier) Notify(_ context.Context, subject, body string) error {
	l.logger.Printf("%s\n%s", subject, body)
	return nil
}

func BuildNotifiers(cfg NotificationConfig, logger *log.Logger) []Notifier {
	notifiers := []Notifier{LogNotifier{logger: logger}}

	if cfg.Telegram.Enabled && cfg.Telegram.BotToken != "" && cfg.Telegram.ChatID != "" {
		notifiers = append(notifiers, TelegramNotifier{
			client:   &http.Client{Timeout: 15 * time.Second},
			botToken: cfg.Telegram.BotToken,
			chatID:   cfg.Telegram.ChatID,
		})
	}

	if cfg.Email.Enabled && cfg.Email.SMTPHost != "" && len(cfg.Email.Recipients) > 0 {
		notifiers = append(notifiers, EmailNotifier{cfg: cfg.Email})
	}

	return notifiers
}
