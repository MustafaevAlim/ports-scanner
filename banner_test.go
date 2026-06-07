package main

import "testing"

func TestGuessService(t *testing.T) {
	tests := []struct {
		port   int
		banner string
		want   string
	}{
		{port: 22, banner: "SSH-2.0-OpenSSH_9.0", want: "ssh"},
		{port: 80, banner: "HTTP/1.1 200 OK", want: "http"},
		{port: 6379, banner: "+PONG redis", want: "redis"},
		{port: 5432, banner: "", want: "postgres"},
	}

	for _, tt := range tests {
		if got := GuessService(tt.port, tt.banner); got != tt.want {
			t.Fatalf("port %d banner %q: want %q, got %q", tt.port, tt.banner, tt.want, got)
		}
	}
}
