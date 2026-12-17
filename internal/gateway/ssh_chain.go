package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"duoduo-terminal/internal/model"

	"golang.org/x/crypto/ssh"
)

const defaultDialTimeout = 15 * time.Second

// DialFunc dials a network address with context support.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ResolvedHop holds decrypted connection and authentication details for a single SSH bastion hop.
type ResolvedHop struct {
	Name       string
	Host       string
	Port       int
	AuthType   string
	Username   string
	Secret     string
	Passphrase string
}

// HopTestResult reports the connectivity test result for a single hop in an SSH jump chain.
type HopTestResult struct {
	Index     int    `json:"index"`
	Name      string `json:"name"`
	Addr      string `json:"addr"`
	Success   bool   `json:"success"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// BuildSSHClientConfig constructs an *ssh.ClientConfig supporting password (with
// keyboard-interactive fallback) and private_key (with optional passphrase).
func BuildSSHClientConfig(username, authType, secret, passphrase string, timeout time.Duration) (*ssh.ClientConfig, error) {
	if username == "" {
		return nil, errors.New("ssh username is required")
	}
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}

	var authMethods []ssh.AuthMethod
	switch authType {
	case "", model.AuthTypePassword:
		authMethods = append(authMethods,
			ssh.Password(secret),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = secret
				}
				return answers, nil
			}),
		)
	case model.AuthTypePrivateKey:
		if secret == "" {
			return nil, errors.New("ssh private key is empty")
		}
		var (
			signer ssh.Signer
			err    error
		)
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(secret), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(secret))
		}
		if err != nil {
			return nil, fmt.Errorf("parse ssh private key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	default:
		return nil, fmt.Errorf("unsupported ssh auth type: %q", authType)
	}

	return &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         timeout,
	}, nil
}

// DialSSHChain connects sequentially through 1..N SSH bastion hops and then dials targetAddr
// from the final SSH hop. The returned cleanup function closes all SSH clients in reverse order.
func DialSSHChain(ctx context.Context, hops []ResolvedHop, baseDial DialFunc, targetAddr string) (net.Conn, func(), error) {
	if len(hops) == 0 {
		return nil, nil, errors.New("ssh chain requires at least one hop")
	}
	if baseDial == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout}
		baseDial = d.DialContext
	}

	clients := make([]*ssh.Client, 0, len(hops))
	cleanup := makeCleanup(clients)

	for i, hop := range hops {
		client, err := dialHop(ctx, hop, i, clients, baseDial)
		if err != nil {
			makeCleanup(clients)()
			return nil, nil, err
		}
		clients = append(clients, client)
	}

	cleanup = makeCleanup(clients)
	lastClient := clients[len(clients)-1]

	targetConn, err := lastClient.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("dial target %s via final hop: %w", targetAddr, err)
	}

	return targetConn, cleanup, nil
}

// TestSSHChain connects through every hop sequentially, returning per-hop latency and status.
func TestSSHChain(ctx context.Context, hops []ResolvedHop, baseDial DialFunc) ([]HopTestResult, error) {
	if len(hops) == 0 {
		return nil, errors.New("ssh chain requires at least one hop")
	}
	if baseDial == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout}
		baseDial = d.DialContext
	}

	clients := make([]*ssh.Client, 0, len(hops))
	defer func() {
		makeCleanup(clients)()
	}()

	results := make([]HopTestResult, 0, len(hops))
	for i, hop := range hops {
		port := hop.Port
		if port <= 0 {
			port = 22
		}
		addr := net.JoinHostPort(hop.Host, strconv.Itoa(port))
		name := hop.Name
		if name == "" {
			name = fmt.Sprintf("Hop %d", i+1)
		}

		start := time.Now()
		client, err := dialHop(ctx, hop, i, clients, baseDial)
		elapsed := time.Since(start).Milliseconds()

		res := HopTestResult{
			Index:     i,
			Name:      name,
			Addr:      addr,
			LatencyMs: elapsed,
		}
		if err != nil {
			res.Success = false
			res.Error = err.Error()
			results = append(results, res)
			return results, err
		}
		res.Success = true
		results = append(results, res)
		clients = append(clients, client)
	}

	return results, nil
}

func dialHop(ctx context.Context, hop ResolvedHop, index int, prevClients []*ssh.Client, baseDial DialFunc) (*ssh.Client, error) {
	port := hop.Port
	if port <= 0 {
		port = 22
	}
	hopAddr := net.JoinHostPort(hop.Host, strconv.Itoa(port))

	cfg, err := BuildSSHClientConfig(hop.Username, hop.AuthType, hop.Secret, hop.Passphrase, defaultDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("hop %d (%s): %w", index+1, hopAddr, err)
	}

	var rawConn net.Conn
	if index == 0 {
		rawConn, err = baseDial(ctx, "tcp", hopAddr)
	} else {
		rawConn, err = prevClients[index-1].DialContext(ctx, "tcp", hopAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("hop %d (%s) dial failed: %w", index+1, hopAddr, err)
	}

	// Ensure context cancellation aborts an in-flight SSH handshake.
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
		case <-stopWatch:
		}
	}()

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, hopAddr, cfg)
	close(stopWatch)
	if err != nil {
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("hop %d (%s) handshake cancelled: %w", index+1, hopAddr, ctx.Err())
		}
		return nil, fmt.Errorf("hop %d (%s) ssh handshake failed: %w", index+1, hopAddr, err)
	}

	return ssh.NewClient(sshConn, chans, reqs), nil
}

func makeCleanup(clients []*ssh.Client) func() {
	snapshot := make([]*ssh.Client, len(clients))
	copy(snapshot, clients)
	var once sync.Once
	return func() {
		once.Do(func() {
			for i := len(snapshot) - 1; i >= 0; i-- {
				_ = snapshot[i].Close()
			}
		})
	}
}
