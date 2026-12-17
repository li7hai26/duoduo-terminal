package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// CastRecorder writes Asciinema v2 (.cast) terminal recordings.
type CastRecorder struct {
	mu        sync.Mutex
	file      *os.File
	startedAt time.Time
	closed    bool
}

type castHeader struct {
	Version   int    `json:"version"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Timestamp int64  `json:"timestamp"`
	Title     string `json:"title,omitempty"`
}

// NewCastRecorder creates a new Asciinema v2 recording file and writes its header line.
func NewCastRecorder(path string, width, height int, title string) (*CastRecorder, error) {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	hdr := castHeader{
		Version:   2,
		Width:     width,
		Height:    height,
		Timestamp: now.Unix(),
		Title:     title,
	}
	b, err := json.Marshal(hdr)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return nil, err
	}

	return &CastRecorder{
		file:      f,
		startedAt: now,
	}, nil
}

// WriteOutput appends an output ("o") event to the cast recording.
func (r *CastRecorder) WriteOutput(data []byte) {
	if len(data) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.file == nil {
		return
	}
	elapsed := math.Round(time.Since(r.startedAt).Seconds()*1e6) / 1e6
	line, err := json.Marshal([]any{elapsed, "o", string(data)})
	if err != nil {
		return
	}
	_, _ = r.file.Write(append(line, '\n'))
}

// Resize appends a resize ("r") event to the cast recording.
func (r *CastRecorder) Resize(w, h int) {
	if w <= 0 || h <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.file == nil {
		return
	}
	elapsed := math.Round(time.Since(r.startedAt).Seconds()*1e6) / 1e6
	line, err := json.Marshal([]any{elapsed, "r", fmt.Sprintf("%dx%d", w, h)})
	if err != nil {
		return
	}
	_, _ = r.file.Write(append(line, '\n'))
}

// Close flushes and closes the underlying cast file. Safe to call multiple times.
func (r *CastRecorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.file == nil {
		return nil
	}
	return r.file.Close()
}

// GuacRecorder writes timestamped Guacamole protocol instructions (.guac).
type GuacRecorder struct {
	mu        sync.Mutex
	file      *os.File
	startedAt time.Time
	closed    bool
}

// NewGuacRecorder creates a new Guacamole recording file.
func NewGuacRecorder(path string) (*GuacRecorder, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &GuacRecorder{
		file:      f,
		startedAt: time.Now(),
	}, nil
}

// WriteInstruction records a single Guacamole instruction prefixed by elapsed milliseconds.
func (r *GuacRecorder) WriteInstruction(raw string) {
	if raw == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.file == nil {
		return
	}
	elapsedMs := time.Since(r.startedAt).Milliseconds()
	_, _ = fmt.Fprintf(r.file, "%d %s\n", elapsedMs, raw)
}

// Close closes the underlying Guacamole recording file. Safe to call multiple times.
func (r *GuacRecorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.file == nil {
		return nil
	}
	return r.file.Close()
}

// CommandExtractor parses raw terminal input streams into executed shell commands.
type CommandExtractor struct {
	mu        sync.Mutex
	buf       []byte
	escState  int // 0=none, 1=ESC, 2=CSI (\x1b[), 3=OSC (\x1b]), 4=SS3 (\x1bO), 5=OSC-ESC
	onCommand func(string)
}

const (
	escNone = iota
	escStart
	escCSI
	escOSC
	escSS3
	escOSCEsc
)

// NewCommandExtractor creates a CommandExtractor that invokes onCommand for each submitted command.
func NewCommandExtractor(onCommand func(string)) *CommandExtractor {
	return &CommandExtractor{
		onCommand: onCommand,
	}
}

// Feed processes raw bytes typed into a terminal and invokes onCommand whenever a command is submitted.
func (e *CommandExtractor) Feed(data []byte) {
	var emitted []string

	e.mu.Lock()
	for _, b := range data {
		switch e.escState {
		case escStart:
			switch b {
			case '[':
				e.escState = escCSI
			case ']':
				e.escState = escOSC
			case 'O':
				e.escState = escSS3
			default:
				e.escState = escNone
			}
			continue
		case escCSI:
			// CSI sequence ends with a byte in 0x40..0x7E
			if b >= 0x40 && b <= 0x7e {
				e.escState = escNone
			}
			continue
		case escOSC:
			if b == 0x07 { // BEL terminates OSC
				e.escState = escNone
			} else if b == 0x1b {
				e.escState = escOSCEsc
			}
			continue
		case escOSCEsc:
			// ST is ESC \
			if b == '\\' {
				e.escState = escNone
			} else {
				e.escState = escOSC
			}
			continue
		case escSS3:
			e.escState = escNone
			continue
		}

		switch b {
		case 0x1b: // ESC
			e.escState = escStart
		case '\r', '\n':
			cmd := strings.TrimSpace(string(e.buf))
			e.buf = e.buf[:0]
			if cmd != "" {
				emitted = append(emitted, cmd)
			}
		case 0x7f, 0x08: // DEL / Backspace
			if len(e.buf) > 0 {
				_, size := utf8.DecodeLastRune(e.buf)
				if size > 0 && size <= len(e.buf) {
					e.buf = e.buf[:len(e.buf)-size]
				} else {
					e.buf = e.buf[:len(e.buf)-1]
				}
			}
		case 0x03, 0x15: // Ctrl+C, Ctrl+U
			e.buf = e.buf[:0]
		case '\t':
			e.buf = append(e.buf, ' ')
		default:
			if b >= 0x20 {
				e.buf = append(e.buf, b)
			}
		}
	}
	cb := e.onCommand
	e.mu.Unlock()

	if cb != nil {
		for _, cmd := range emitted {
			cb(cmd)
		}
	}
}

// ActiveSession represents a live in-memory session that can be inspected or terminated.
type ActiveSession struct {
	SessionID string             `json:"session_id"`
	AssetID   string             `json:"asset_id"`
	AssetName string             `json:"asset_name"`
	Protocol  string             `json:"protocol"`
	Username  string             `json:"username"`
	StartedAt time.Time          `json:"started_at"`
	Cancel    context.CancelFunc `json:"-"`
}

// SessionManager tracks active sessions in memory and supports real-time termination (Kick).
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*ActiveSession
}

// NewSessionManager creates an empty SessionManager.
func NewSessionManager() *SessionManager {
	return &SessionManager{
		sessions: make(map[string]*ActiveSession),
	}
}

// Register adds or replaces an active session in the manager.
func (m *SessionManager) Register(sess *ActiveSession) {
	if sess == nil || sess.SessionID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[sess.SessionID] = sess
}

// Unregister removes a session from the manager.
func (m *SessionManager) Unregister(sessionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, sessionID)
}

// Kick cancels and removes an active session by ID. Returns true if the session existed.
func (m *SessionManager) Kick(sessionID string) bool {
	m.mu.Lock()
	sess, ok := m.sessions[sessionID]
	if ok {
		delete(m.sessions, sessionID)
	}
	m.mu.Unlock()

	if !ok {
		return false
	}
	if sess.Cancel != nil {
		sess.Cancel()
	}
	return true
}

// List returns a snapshot of all currently active sessions sorted by StartedAt descending.
func (m *SessionManager) List() []*ActiveSession {
	m.mu.RLock()
	out := make([]*ActiveSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

// Count returns the number of currently active sessions.
func (m *SessionManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}
