// Package term contains terminal-level primitives: the shared scrollback ring,
// the shell-integration marker parser, ANSI stripping and the PTY backends
// (local process, upstream SSH).
package term

import "sync"

// Ring is a fixed-capacity byte ring that also tracks the absolute stream
// offset, so readers keep a cursor and can detect gaps after the buffer wraps.
type Ring struct {
	mu     sync.Mutex
	buf    []byte
	total  int64         // bytes ever written
	notify chan struct{} // closed and replaced on every write (broadcast)
}

func NewRing(capacity int) *Ring {
	if capacity < 4096 {
		capacity = 4096
	}
	return &Ring{buf: make([]byte, 0, capacity), notify: make(chan struct{})}
}

func (r *Ring) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	r.mu.Lock()
	capacity := cap(r.buf)
	if len(p) >= capacity {
		r.buf = append(r.buf[:0], p[len(p)-capacity:]...)
	} else {
		if len(r.buf)+len(p) > capacity {
			drop := len(r.buf) + len(p) - capacity
			r.buf = append(r.buf[:0], r.buf[drop:]...)
		}
		r.buf = append(r.buf, p...)
	}
	r.total += int64(len(p))
	close(r.notify)
	r.notify = make(chan struct{})
	r.mu.Unlock()
}

// Total is the absolute offset of the end of the stream.
func (r *Ring) Total() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total
}

// Start is the absolute offset of the oldest byte still buffered.
func (r *Ring) Start() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total - int64(len(r.buf))
}

// ReadFrom returns a copy of the bytes from offset (at most max, 0 = all),
// the next offset, and whether bytes before offset were already discarded.
func (r *Ring) ReadFrom(offset int64, max int) (data []byte, next int64, gap bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	start := r.total - int64(len(r.buf))
	if offset < start {
		gap = true
		offset = start
	}
	if offset > r.total {
		offset = r.total
	}
	from := int(offset - start)
	to := len(r.buf)
	if max > 0 && to-from > max {
		to = from + max
	}
	data = append([]byte(nil), r.buf[from:to]...)
	return data, start + int64(to), gap
}

// Wait returns a channel that is closed on the next write.
func (r *Ring) Wait() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.notify
}

// Reset drops the buffered bytes (used on reconnect) but keeps the offset
// monotonic so readers see a gap instead of stale data.
func (r *Ring) Reset() {
	r.mu.Lock()
	r.buf = r.buf[:0]
	close(r.notify)
	r.notify = make(chan struct{})
	r.mu.Unlock()
}
