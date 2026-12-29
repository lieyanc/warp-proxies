package web

import (
	"bytes"
	"strings"
	"sync"
)

const (
	defaultLogBufferCapacity = 1000
	subscriberChannelSize    = 256
	maxLogLineBytes          = 16 << 10
)

// LogBuffer captures log output into an in-memory ring buffer and fans out
// each complete line to active SSE subscribers without blocking writers.
type LogBuffer struct {
	mu        sync.Mutex
	max       int
	lines     []string
	head      int
	pending   []byte
	truncated bool
	subs      map[chan string]struct{}
}

func NewLogBuffer(capacity int) *LogBuffer {
	if capacity <= 0 {
		capacity = defaultLogBufferCapacity
	}
	return &LogBuffer{
		max:   capacity,
		lines: make([]string, 0, capacity),
		subs:  make(map[chan string]struct{}),
	}
}

func (b *LogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n := len(p)
	for len(p) > 0 {
		part, rest, complete := bytes.Cut(p, []byte{'\n'})
		if room := maxLogLineBytes - len(b.pending); len(part) > room {
			part = part[:room]
			b.truncated = true
		}
		if !complete {
			b.pending = append(b.pending, part...)
			break
		}
		if len(b.pending) > 0 {
			part = append(b.pending, part...)
			b.pending = b.pending[:0]
		}
		line := string(bytes.TrimRight(part, "\r"))
		if b.truncated {
			line = strings.ToValidUTF8(line, "�") + " … [truncated]"
			b.truncated = false
		}
		b.appendLineLocked(line)
		p = rest
	}
	return n, nil
}

func (b *LogBuffer) appendLineLocked(line string) {
	if len(b.lines) < b.max {
		b.lines = append(b.lines, line)
	} else {
		b.lines[b.head] = line
		b.head = (b.head + 1) % b.max
	}
	for ch := range b.subs {
		select {
		case ch <- line:
		default:
		}
	}
}

// Subscribe returns a snapshot of buffered log lines, a channel receiving
// subsequent lines, and an unsubscribe function that must be called when done.
func (b *LogBuffer) Subscribe() ([]string, <-chan string, func()) {
	ch := make(chan string, subscriberChannelSize)

	b.mu.Lock()
	history := make([]string, len(b.lines))
	n := copy(history, b.lines[b.head:])
	copy(history[n:], b.lines[:b.head])
	b.subs[ch] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, ch)
			b.mu.Unlock()
		})
	}
	return history, ch, unsub
}
