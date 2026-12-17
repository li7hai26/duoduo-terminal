package protocol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"duoduo-terminal/internal/gateway"
	"duoduo-terminal/internal/model"
)

// FileEntry represents a remote file or directory entry returned by the SSH file manager.
type FileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime string `json:"mod_time"`
}

// shellQuote wraps s in single quotes and escapes embedded single quotes for POSIX shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func dialSSHClient(ctx context.Context, deps *HandlerDeps, asset *model.Asset) (*ssh.Client, func(), error) {
	port := asset.Port
	if port <= 0 {
		port = 22
	}
	targetAddr := fmt.Sprintf("%s:%d", asset.Host, port)

	rawConn, cleanup, _, err := deps.Router.Dial(ctx, asset, deps.Store)
	if err != nil {
		return nil, nil, fmt.Errorf("dial target: %w", err)
	}

	sshUser, authType, secret, passphrase, err := deps.Router.ResolveAssetAuth(asset, deps.Store)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, fmt.Errorf("resolve auth: %w", err)
	}

	sshCfg, err := gateway.BuildSSHClientConfig(sshUser, authType, secret, passphrase, 15*time.Second)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, fmt.Errorf("build ssh config: %w", err)
	}

	c, chans, reqs, err := ssh.NewClientConn(rawConn, targetAddr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, fmt.Errorf("ssh handshake: %w", err)
	}

	client := ssh.NewClient(c, chans, reqs)
	closeAll := func() {
		_ = client.Close()
		if cleanup != nil {
			cleanup()
		}
	}
	return client, closeAll, nil
}

func runSSHExec(ctx context.Context, client *ssh.Client, cmd string, stdin []byte) ([]byte, []byte, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, nil, err
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return nil, nil, ctx.Err()
	case err := <-done:
		return stdout.Bytes(), stderr.Bytes(), err
	}
}

// ListDir lists files in dirPath on the remote SSH host.
// It returns both the resolved entries and handles both Linux (GNU/BusyBox) and macOS/BSD `ls -la` output.
func ListDir(ctx context.Context, deps *HandlerDeps, asset *model.Asset, dirPath string) ([]FileEntry, error) {
	client, cleanup, err := dialSSHClient(ctx, deps, asset)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	var cdCmd string
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" || trimmed == "~" {
		cdCmd = "cd ~"
	} else {
		cdCmd = "cd -- " + shellQuote(trimmed)
	}

	// Print resolved absolute path on line 1, followed by a sentinel, then `ls -la`.
	cmd := cdCmd + ` && pwd && printf '__DUODUO_LS_START__\n' && (LC_ALL=C ls -la --full-time 2>/dev/null || LC_ALL=C ls -la)`
	out, stderr, err := runSSHExec(ctx, client, cmd, nil)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("list directory failed: %s", msg)
	}

	raw := string(out)
	parts := strings.SplitN(raw, "__DUODUO_LS_START__\n", 2)
	if len(parts) != 2 {
		return nil, errors.New("unexpected ls output format")
	}

	resolvedDir := strings.TrimSpace(parts[0])
	if resolvedDir == "" {
		resolvedDir = "/"
	}

	entries := parseLSOutput(resolvedDir, parts[1])
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries, nil
}

func parseLSOutput(baseDir, output string) []FileEntry {
	lines := strings.Split(output, "\n")
	entries := make([]FileEntry, 0, len(lines))

	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "total ") {
			continue
		}
		entry, ok := parseLSLine(baseDir, line)
		if !ok {
			continue
		}
		if entry.Name == "." || entry.Name == ".." {
			continue
		}
		entries = append(entries, entry)
	}
	return entries
}

func parseLSLine(baseDir, line string) (FileEntry, bool) {
	// Standard POSIX `ls -la`:
	//   drwxr-xr-x 2 root root 4096 2025-01-01 12:34:56.000000000 +0000 dirname
	//   -rw-r--r-- 1 user group 1234 Jan  2 15:04 file name with spaces.txt
	//   lrwxrwxrwx 1 user group   11 Jan  2 2024 link -> target
	fields := strings.Fields(line)
	if len(fields) < 8 {
		return FileEntry{}, false
	}

	mode := fields[0]
	if len(mode) < 10 {
		return FileEntry{}, false
	}

	size, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		// Handle device nodes where field 4 is "major," and field 5 is "minor"
		size = 0
	}

	// Determine whether date format is `--full-time` (YYYY-MM-DD HH:MM:SS... +ZZZZ)
	// or standard 3-token format (Mon DD HH:MM or Mon DD YYYY).
	var modTime string
	var nameStartTokenIdx int

	if len(fields) >= 9 && len(fields[5]) == 10 && fields[5][4] == '-' && fields[5][7] == '-' {
		// GNU --full-time: fields[5]=date, fields[6]=time, fields[7]=tz, fields[8..]=name
		timePart := fields[6]
		if dotIdx := strings.IndexByte(timePart, '.'); dotIdx > 0 {
			timePart = timePart[:dotIdx]
		}
		modTime = fields[5] + " " + timePart
		nameStartTokenIdx = 8
	} else {
		// Standard ls -la: fields[5]=Mon, fields[6]=Day, fields[7]=Time/Year, fields[8..]=name
		if len(fields) < 9 {
			return FileEntry{}, false
		}
		modTime = fields[5] + " " + fields[6] + " " + fields[7]
		nameStartTokenIdx = 8
	}

	name := extractTailAfterTokens(line, nameStartTokenIdx)
	if name == "" {
		return FileEntry{}, false
	}

	// Strip symlink target display ("name -> target")
	if strings.HasPrefix(mode, "l") {
		if idx := strings.Index(name, " -> "); idx > 0 {
			name = name[:idx]
		}
	}

	isDir := strings.HasPrefix(mode, "d")
	fullPath := path.Join(baseDir, name)
	if !strings.HasPrefix(fullPath, "/") {
		fullPath = "/" + fullPath
	}

	return FileEntry{
		Name:    name,
		Path:    fullPath,
		IsDir:   isDir,
		Size:    size,
		Mode:    mode,
		ModTime: modTime,
	}, true
}

// extractTailAfterTokens returns the substring of line starting at the Nth (0-indexed)
// whitespace-delimited token, preserving internal spaces in filenames.
func extractTailAfterTokens(line string, tokenIdx int) string {
	i := 0
	n := len(line)
	for tok := 0; tok < tokenIdx; tok++ {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
	}
	for i < n && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= n {
		return ""
	}
	return line[i:]
}

// DownloadFile reads the contents of filePath on the remote SSH host.
func DownloadFile(ctx context.Context, deps *HandlerDeps, asset *model.Asset, filePath string) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, errors.New("file path is required")
	}
	client, cleanup, err := dialSSHClient(ctx, deps, asset)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	cmd := "cat -- " + shellQuote(filePath)
	out, stderr, err := runSSHExec(ctx, client, cmd, nil)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("download failed: %s", msg)
	}
	return out, nil
}

// UploadFile writes content to filePath on the remote SSH host.
func UploadFile(ctx context.Context, deps *HandlerDeps, asset *model.Asset, filePath string, content []byte) error {
	if strings.TrimSpace(filePath) == "" {
		return errors.New("file path is required")
	}
	client, cleanup, err := dialSSHClient(ctx, deps, asset)
	if err != nil {
		return err
	}
	defer cleanup()

	cmd := "cat > " + shellQuote(filePath)
	_, stderr, err := runSSHExec(ctx, client, cmd, content)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("upload failed: %s", msg)
	}
	return nil
}

// Mkdir creates a directory (including parents) on the remote SSH host.
func Mkdir(ctx context.Context, deps *HandlerDeps, asset *model.Asset, dirPath string) error {
	if strings.TrimSpace(dirPath) == "" {
		return errors.New("directory path is required")
	}
	client, cleanup, err := dialSSHClient(ctx, deps, asset)
	if err != nil {
		return err
	}
	defer cleanup()

	cmd := "mkdir -p -- " + shellQuote(dirPath)
	_, stderr, err := runSSHExec(ctx, client, cmd, nil)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("mkdir failed: %s", msg)
	}
	return nil
}

// Remove deletes a file or directory on the remote SSH host.
func Remove(ctx context.Context, deps *HandlerDeps, asset *model.Asset, targetPath string) error {
	cleaned := path.Clean(strings.TrimSpace(targetPath))
	if cleaned == "" || cleaned == "." || cleaned == "/" {
		return errors.New("refusing to remove root or empty path")
	}
	client, cleanup, err := dialSSHClient(ctx, deps, asset)
	if err != nil {
		return err
	}
	defer cleanup()

	cmd := "rm -rf -- " + shellQuote(targetPath)
	_, stderr, err := runSSHExec(ctx, client, cmd, nil)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("remove failed: %s", msg)
	}
	return nil
}
