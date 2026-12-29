package web

import (
	"bytes"
	"sync"
)

const (
	defaultLogBufferCapacity = 1000
	subscriberChannelSize    = 256
)

// LogBuffer captures log output into an in-memory ring buffer and fans out
// each complete line to active SSE subscribers without blocking writers.
type LogBuffer struct {
	mu      sync.Mutex
	max     int
	lines   []string
	pending []byte
	subs    map[chan string]struct{}
}

func NewLogBuffer(capacity int) *LogBuffer {
	if capacity <= 0 {
		capacity = defaultLogBufferCapacity
	}
	return &LogBuffer{
		max:  capacity,
		subs: make(map[chan string]struct{}),
	}
}

func (b *LogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.pending = append(b.pending, p...)
	for {
		idx := bytes.IndexByte(b.pending, '\n')
		if idx < 0 {
			break
		}
		line := string(bytes.TrimRight(b.pending[:idx], "\r"))
		b.pending = b.pending[idx+1:]
		b.appendLineLocked(line)
	}
	return len(p), nil
}

func (b *LogBuffer) appendLineLocked(line string) {
	if len(b.lines) >= b.max {
		copy(b.lines, b.lines[1:])
		b.lines[len(b.lines)-1] = line
	} else {
		b.lines = append(b.lines, line)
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
	copy(history, b.lines)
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
