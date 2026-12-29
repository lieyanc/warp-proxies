package web

import (
	"context"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func BenchmarkLogBufferWrite(b *testing.B) {
	logs := NewLogBuffer(1000)
	line := []byte("time=2026-12-29T12:00:00Z level=INFO msg=test tag=masque-1\n")
	for range 1000 {
		_, _ = logs.Write(line)
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = logs.Write(line)
	}
}

func TestLogHistoryOrderAndBounds(t *testing.T) {
	logs := NewLogBuffer(3)
	for _, part := range []string{"first\nsecond\r", "\nthi", "rd\nfourth\nfifth\n", "six"} {
		if n, err := io.WriteString(logs, part); n != len(part) || err != nil {
			t.Fatalf("write = %d, %v", n, err)
		}
	}
	snapshot, live, unsub := logs.Subscribe()
	defer unsub()
	if !slices.Equal(snapshot, []string{"third", "fourth", "fifth"}) {
		t.Fatalf("history out of order: %q", snapshot)
	}
	_, _ = io.WriteString(logs, "th\r\n")
	if got := <-live; got != "sixth" {
		t.Fatalf("split record = %q", got)
	}
	for range 3 {
		_, _ = io.WriteString(logs, strings.Repeat("x", maxLogLineBytes))
	}
	if len(logs.pending) > maxLogLineBytes {
		t.Fatal("unterminated log line grew past the cap")
	}
	_, _ = io.WriteString(logs, "\nafter\n")
	if got := <-live; !strings.HasSuffix(got, "[truncated]") || len(got) > maxLogLineBytes+32 {
		t.Fatal("expected one bounded record with truncation marker")
	}
	if got := <-live; got != "after" {
		t.Fatalf("log record following truncation = %q", got)
	}
	if snapshot[0] != "third" {
		t.Fatal("history changed after subscribing")
	}
	unsub()
	_, _ = io.WriteString(logs, "last\n")
	if len(live) != 0 {
		t.Fatal("received lines after unsubscribing")
	}
}

type brokenStream struct{ *httptest.ResponseRecorder }

func (brokenStream) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestStreamLogsUnsubscribesOnWriteError(t *testing.T) {
	logs := NewLogBuffer(10)
	_, _ = io.WriteString(logs, "history\n")
	h := NewHandler(nil, nil, nil, nil, logs)
	defer h.cancel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, "GET", "/api/logs", nil)
	h.StreamLogs(brokenStream{httptest.NewRecorder()}, req)
	if ctx.Err() != nil || len(logs.subs) != 0 {
		t.Fatal("write failure did not terminate the subscription immediately")
	}
}
