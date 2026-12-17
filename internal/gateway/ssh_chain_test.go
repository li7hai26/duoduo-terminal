package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"duoduo-terminal/internal/crypto"
	"duoduo-terminal/internal/model"
	"duoduo-terminal/internal/tunnel"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// directTCPIPData matches RFC 4254 section 7.2 for direct-tcpip channel open requests.
type directTCPIPData struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

// startTestSSHServer starts an in-process SSH server supporting direct-tcpip forwarding.
func startTestSSHServer(t *testing.T, expectedUser, expectedPassword string, expectedPubKey ssh.PublicKey) (host string, port int, stop func()) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	require.NoError(t, err)

	cfg := &ssh.ServerConfig{}
	if expectedPassword != "" {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == expectedUser && string(pass) == expectedPassword {
				return nil, nil
			}
			return nil, errors.New("invalid password")
		}
	}
	if expectedPubKey != nil {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == expectedUser && string(key.Marshal()) == string(expectedPubKey.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("invalid public key")
		}
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTestSSHConn(rawConn, cfg)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func handleTestSSHConn(rawConn net.Conn, cfg *ssh.ServerConfig) {
	defer rawConn.Close()
	sconn, chans, reqs, err := ssh.NewServerConn(rawConn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()

	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "direct-tcpip" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		var payload directTCPIPData
		if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
			_ = newChan.Reject(ssh.Prohibited, "invalid direct-tcpip payload")
			continue
		}
		target := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
		destConn, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			_ = destConn.Close()
			continue
		}
		go ssh.DiscardRequests(chReqs)
		go func() {
			defer ch.Close()
			defer destConn.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(destConn, ch)
				if tc, ok := destConn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(ch, destConn)
				_ = ch.CloseWrite()
			}()
			wg.Wait()
		}()
	}
}

func startEchoServer(t *testing.T) (host string, port int, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func generateTestEd25519Key(t *testing.T) (privPEM string, pubKey ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	block, err := ssh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	privPEM = string(pem.EncodeToMemory(block))

	pubKey, err = ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return privPEM, pubKey
}

type mockStore struct {
	sshGateways map[string]*model.SSHGateway
	secGateways map[string]*model.SecurityGateway
	credentials map[string]*model.Credential
}

func (m *mockStore) GetSSHGateway(id string) (*model.SSHGateway, error) {
	gw, ok := m.sshGateways[id]
	if !ok {
		return nil, fmt.Errorf("ssh gateway %s not found", id)
	}
	return gw, nil
}

func (m *mockStore) GetSecurityGateway(id string) (*model.SecurityGateway, error) {
	for _, gw := range m.secGateways {
		if gw.ID == id {
			return gw, nil
		}
	}
	return nil, fmt.Errorf("security gateway %s not found", id)
}

func (m *mockStore) GetSecurityGatewayByToken(token string) (*model.SecurityGateway, error) {
	gw, ok := m.secGateways[token]
	if !ok {
		return nil, errors.New("invalid token")
	}
	return gw, nil
}

func (m *mockStore) UpdateSecurityGatewayStatus(id, status, remoteIP, hostname, osName, arch, version string) error {
	return nil
}

func (m *mockStore) GetCredential(id string) (*model.Credential, error) {
	c, ok := m.credentials[id]
	if !ok {
		return nil, fmt.Errorf("credential %s not found", id)
	}
	return c, nil
}

func TestTwoHopSSHChainAndTestSSHChain(t *testing.T) {
	// Hop 1 uses password auth; Hop 2 uses ed25519 private key auth.
	hop1Host, hop1Port, stopHop1 := startTestSSHServer(t, "jump1", "pass1", nil)
	defer stopHop1()

	privPEM, pubKey := generateTestEd25519Key(t)
	hop2Host, hop2Port, stopHop2 := startTestSSHServer(t, "jump2", "", pubKey)
	defer stopHop2()

	echoHost, echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()

	hops := []ResolvedHop{
		{
			Name:     "Bastion-1",
			Host:     hop1Host,
			Port:     hop1Port,
			AuthType: model.AuthTypePassword,
			Username: "jump1",
			Secret:   "pass1",
		},
		{
			Name:     "Bastion-2",
			Host:     hop2Host,
			Port:     hop2Port,
			AuthType: model.AuthTypePrivateKey,
			Username: "jump2",
			Secret:   privPEM,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Test TestSSHChain succeeds on both hops.
	results, err := TestSSHChain(ctx, hops, nil)
	require.NoError(t, err)
	require.Len(t, results, 2)
	assert.True(t, results[0].Success)
	assert.Equal(t, "Bastion-1", results[0].Name)
	assert.True(t, results[1].Success)
	assert.Equal(t, "Bastion-2", results[1].Name)

	// Test DialSSHChain end-to-end to echo server.
	targetAddr := net.JoinHostPort(echoHost, strconv.Itoa(echoPort))
	conn, cleanup, err := DialSSHChain(ctx, hops, nil, targetAddr)
	require.NoError(t, err)
	defer cleanup()
	defer conn.Close()

	msg := []byte("hello through 2-hop ssh jump chain!")
	_, err = conn.Write(msg)
	require.NoError(t, err)

	buf := make([]byte, len(msg))
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, msg, buf)

	// Test TestSSHChain failure on hop 2 with wrong password.
	badHops := []ResolvedHop{
		hops[0],
		{
			Name:     "Bastion-2-Bad",
			Host:     hop2Host,
			Port:     hop2Port,
			AuthType: model.AuthTypePassword,
			Username: "jump2",
			Secret:   "wrong-pass",
		},
	}
	badRes, err := TestSSHChain(ctx, badHops, nil)
	assert.Error(t, err)
	require.Len(t, badRes, 2)
	assert.True(t, badRes[0].Success)
	assert.False(t, badRes[1].Success)
	assert.NotEmpty(t, badRes[1].Error)
}

func TestHybridReverseSecurityGatewayAndTwoHopSSH(t *testing.T) {
	// Spin up Hop 1, Hop 2, and Target Echo Server.
	hop1Host, hop1Port, stopHop1 := startTestSSHServer(t, "hop1user", "hop1pass", nil)
	defer stopHop1()

	privPEM, pubKey := generateTestEd25519Key(t)
	hop2Host, hop2Port, stopHop2 := startTestSSHServer(t, "hop2user", "", pubKey)
	defer stopHop2()

	echoHost, echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()

	cipher := crypto.NewCipher("test-encryption-secret")
	hop1SecretEnc, err := cipher.Encrypt("hop1pass")
	require.NoError(t, err)
	hop2KeyEnc, err := cipher.Encrypt(privPEM)
	require.NoError(t, err)
	credSecretEnc, err := cipher.Encrypt("target-password")
	require.NoError(t, err)

	sshGW := &model.SSHGateway{
		ID:                "ssh-gw-hybrid",
		Name:              "TwoHop-Internal",
		SecurityGatewayID: "sec-gw-1",
	}
	require.NoError(t, sshGW.MarshalHops([]model.SSHHop{
		{
			Name:      "DMZ-Jump",
			Host:      hop1Host,
			Port:      hop1Port,
			AuthType:  model.AuthTypePassword,
			Username:  "hop1user",
			SecretEnc: hop1SecretEnc,
		},
		{
			Name:      "Core-Jump",
			Host:      hop2Host,
			Port:      hop2Port,
			AuthType:  model.AuthTypePrivateKey,
			Username:  "hop2user",
			SecretEnc: hop2KeyEnc,
		},
	}))

	secGW := &model.SecurityGateway{
		ID:    "sec-gw-1",
		Name:  "VPC-Reverse-Agent",
		Token: "hybrid-token-xyz",
	}

	store := &mockStore{
		sshGateways: map[string]*model.SSHGateway{
			sshGW.ID: sshGW,
		},
		secGateways: map[string]*model.SecurityGateway{
			secGW.Token: secGW,
		},
		credentials: map[string]*model.Credential{
			"cred-1": {
				ID:        "cred-1",
				Name:      "Target-Cred",
				AuthType:  model.AuthTypePassword,
				Username:  "root",
				SecretEnc: credSecretEnc,
			},
		},
	}

	// Start GatewayHub over httptest and connect a reverse agent.
	hub := tunnel.NewGatewayHub(store)
	srv := httptest.NewServer(http.HandlerFunc(hub.HandleAgentConnect))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Gateway-Token": {secGW.Token}},
	})
	require.NoError(t, err)

	agentSession := tunnel.NewMuxSession(ctx, wsConn, func(streamID uint32, network, addr string) (net.Conn, error) {
		return net.DialTimeout(network, addr, 5*time.Second)
	})
	defer agentSession.Close()

	require.Eventually(t, func() bool {
		return hub.GetRuntimeInfo(secGW.ID).Online
	}, 3*time.Second, 20*time.Millisecond)

	router := NewRouter(hub, cipher)

	// Verify ResolveAssetAuth with linked CredentialID.
	asset := &model.Asset{
		ID:           "asset-1",
		Name:         "Core-DB-Server",
		Protocol:     model.ProtocolSSH,
		Host:         echoHost,
		Port:         echoPort,
		CredentialID: "cred-1",
		GatewayType:  model.GatewayTypeSSH,
		SSHGatewayID: sshGW.ID,
	}
	user, authType, secret, pass, err := router.ResolveAssetAuth(asset, store)
	require.NoError(t, err)
	assert.Equal(t, "root", user)
	assert.Equal(t, model.AuthTypePassword, authType)
	assert.Equal(t, "target-password", secret)
	assert.Empty(t, pass)

	// Test hybrid TestSSHGateway (Reverse Security Gateway -> Hop 1 -> Hop 2).
	testResults, err := router.TestSSHGateway(ctx, sshGW, store)
	require.NoError(t, err)
	require.Len(t, testResults, 2)
	assert.True(t, testResults[0].Success)
	assert.True(t, testResults[1].Success)

	// Test hybrid Router.Dial (Reverse Security Gateway -> Hop 1 -> Hop 2 -> Target Echo).
	conn, cleanup, gwName, err := router.Dial(ctx, asset, store)
	require.NoError(t, err)
	defer cleanup()
	defer conn.Close()

	assert.Equal(t, "VPC-Reverse-Agent -> TwoHop-Internal", gwName)

	msg := []byte("hybrid reverse-agent + 2-hop ssh gateway echo payload")
	_, err = conn.Write(msg)
	require.NoError(t, err)

	buf := make([]byte, len(msg))
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, msg, buf)
}
