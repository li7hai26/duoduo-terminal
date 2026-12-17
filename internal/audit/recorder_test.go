package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCastRecorder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "session.cast")

	rec, err := NewCastRecorder(path, 120, 40, "SSH prod-1")
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec.WriteOutput([]byte("hello world\r\n"))
		}()
	}
	wg.Wait()
	rec.Resize(100, 30)
	require.NoError(t, rec.Close())
	// Double close is safe and writes after close are no-ops
	rec.WriteOutput([]byte("ignored"))
	require.NoError(t, rec.Close())

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	require.Len(t, lines, 7) // 1 header + 5 output + 1 resize

	var hdr map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &hdr))
	assert.Equal(t, float64(2), hdr["version"])
	assert.Equal(t, float64(120), hdr["width"])
	assert.Equal(t, float64(40), hdr["height"])
	assert.Equal(t, "SSH prod-1", hdr["title"])

	var ev []any
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &ev))
	require.Len(t, ev, 3)
	assert.Equal(t, "o", ev[1])
	assert.Equal(t, "hello world\r\n", ev[2])

	var resizeEv []any
	require.NoError(t, json.Unmarshal([]byte(lines[6]), &resizeEv))
	require.Len(t, resizeEv, 3)
	assert.Equal(t, "r", resizeEv[1])
	assert.Equal(t, "100x30", resizeEv[2])
}

func TestGuacRecorder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rdp.guac")

	rec, err := NewGuacRecorder(path)
	require.NoError(t, err)

	rec.WriteInstruction("4.size,1.0,4.1024,3.768;")
	rec.WriteInstruction("") // ignored
	rec.WriteInstruction("4.sync,1.1;")
	require.NoError(t, rec.Close())
	require.NoError(t, rec.Close())

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	require.Len(t, lines, 2)
	assert.True(t, strings.HasSuffix(lines[0], " 4.size,1.0,4.1024,3.768;"))
	assert.True(t, strings.HasSuffix(lines[1], " 4.sync,1.1;"))
}

func TestCommandExtractor(t *testing.T) {
	var cmds []string
	ext := NewCommandExtractor(func(cmd string) {
		cmds = append(cmds, cmd)
	})

	// Simple command with \r\n
	ext.Feed([]byte("ls -la\r\n"))

	// Backspace (0x7f and 0x08)
	ext.Feed([]byte("cat /etc/passwx\x7fd\x08d\r"))

	// Ctrl+C aborts current buffer
	ext.Feed([]byte("rm -rf /\x03whoami\r"))

	// Ctrl+U clears line
	ext.Feed([]byte("badcmd\x15uptime\n"))

	// ANSI escape sequences (arrow keys CSI \x1b[A, SS3 \x1bOA, OSC \x1b]0;title\x07)
	ext.Feed([]byte("\x1b[A\x1b[B\x1bOAdocker \x1b[1;5Cps\x1b]0;title\x07\r"))

	// Empty / whitespace-only lines should not emit
	ext.Feed([]byte("   \r\n\r"))

	// UTF-8 with backspace
	ext.Feed([]byte("echo 你好吗\x7f\r"))

	assert.Equal(t, []string{
		"ls -la",
		"cat /etc/passwd",
		"whoami",
		"uptime",
		"docker ps",
		"echo 你好",
	}, cmds)
}

func TestSessionManager(t *testing.T) {
	mgr := NewSessionManager()
	assert.Equal(t, 0, mgr.Count())

	ctx1, cancel1 := context.WithCancel(context.Background())
	_, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	t1 := time.Now().Add(-time.Minute)
	t2 := time.Now()

	mgr.Register(&ActiveSession{
		SessionID: "s1",
		AssetID:   "a1",
		AssetName: "web-1",
		Protocol:  "ssh",
		Username:  "alice",
		StartedAt: t1,
		Cancel:    cancel1,
	})
	mgr.Register(&ActiveSession{
		SessionID: "s2",
		AssetID:   "a2",
		AssetName: "win-1",
		Protocol:  "rdp",
		Username:  "bob",
		StartedAt: t2,
		Cancel:    cancel2,
	})

	assert.Equal(t, 2, mgr.Count())
	list := mgr.List()
	require.Len(t, list, 2)
	// Sorted by StartedAt descending
	assert.Equal(t, "s2", list[0].SessionID)
	assert.Equal(t, "s1", list[1].SessionID)

	// Kick s1 cancels ctx1 and removes it
	assert.True(t, mgr.Kick("s1"))
	assert.ErrorIs(t, ctx1.Err(), context.Canceled)
	assert.Equal(t, 1, mgr.Count())

	// Kicking non-existent session returns false
	assert.False(t, mgr.Kick("s1"))
	assert.False(t, mgr.Kick("unknown"))

	mgr.Unregister("s2")
	assert.Equal(t, 0, mgr.Count())
}
