// SPDX-License-Identifier: MIT

package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Log writes the request log, one JSON object per line, from a single
// goroutine so that several listeners can share one sink. Serving never
// waits on it: when the queue is full, entries are dropped and counted.
type Log struct {
	mu      sync.RWMutex
	closed  bool
	queue   chan Record
	done    chan struct{}
	dropped atomic.Int64
}

// Record is one request log entry, as written to the JSON lines sink.
// Credentials (Body, Auth, Cookie) are only ever set for decoy
// requests: real traffic never has them logged.
type Record struct {
	ClientTag    string `json:"client_tag,omitempty"`
	CanaryOrigin string `json:"canary_origin,omitempty"`

	TS       time.Time `json:"ts"`
	Listener string    `json:"listener"`
	IP       string    `json:"ip"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Query    string    `json:"query"`
	Status   int       `json:"status"`
	Class    string    `json:"class"` // real, lure, decoy or bypass
	Kind     string    `json:"kind,omitempty"`
	Bytes    int64     `json:"bytes"`
	MS       float64   `json:"ms"`
	UA       string    `json:"ua"`
	Body     string    `json:"body,omitempty"`          // first KB of a decoy request body
	Auth     string    `json:"authorization,omitempty"` // decoy only
	Cookie   string    `json:"cookie,omitempty"`        // decoy only
}

// NewLog starts a log writing to w. Each tap also receives every entry, in
// order, after it is written; taps run on the log goroutine and must return
// quickly (a slow tap delays the log, which then drops entries).
func NewLog(w io.Writer, taps ...func(Record)) *Log {
	l := &Log{queue: make(chan Record, 4096), done: make(chan struct{})}
	go func() {
		defer close(l.done)
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for r := range l.queue {
			_ = enc.Encode(r)
			for _, tap := range taps {
				tap(r)
			}
		}
	}()
	return l
}

func (l *Log) add(r Record) {
	if l == nil {
		return
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return
	}
	select {
	case l.queue <- r:
	default:
		l.dropped.Add(1)
	}
}

// Close writes the queued entries and stops the log. Later entries are
// discarded.
func (l *Log) Close() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	close(l.queue)
	l.mu.Unlock()
	<-l.done
	if n := l.dropped.Load(); n > 0 {
		fmt.Fprintf(os.Stderr, "clewless: dropped %d request log entries\n", n)
	}
}
