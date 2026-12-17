package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"duoduo-terminal/internal/crypto"
	"duoduo-terminal/internal/model"
	"duoduo-terminal/internal/tunnel"
)

// StoreReader provides read-only lookups needed by Router to resolve gateways and credentials.
type StoreReader interface {
	GetSSHGateway(id string) (*model.SSHGateway, error)
	GetSecurityGateway(id string) (*model.SecurityGateway, error)
	GetCredential(id string) (*model.Credential, error)
}

// Router unifies Direct, Security Gateway (reverse tunnel), SSH Gateway (multi-hop forward jump),
// and Hybrid (Security Gateway -> Multi-hop SSH Gateway) dialing for all protocols.
type Router struct {
	Hub    *tunnel.GatewayHub
	Cipher *crypto.Cipher
}

// NewRouter creates a new unified gateway Router.
func NewRouter(hub *tunnel.GatewayHub, cipher *crypto.Cipher) *Router {
	return &Router{
		Hub:    hub,
		Cipher: cipher,
	}
}

// ResolveAssetAuth resolves the authentication credentials for an asset, using either
// its linked CredentialID or its inline credentials, decrypting secrets via Cipher.
func (r *Router) ResolveAssetAuth(asset *model.Asset, store StoreReader) (username, authType, secret, passphrase string, err error) {
	if asset == nil {
		return "", "", "", "", errors.New("asset is nil")
	}

	if asset.CredentialID != "" {
		if store == nil {
			return "", "", "", "", errors.New("store is required to resolve credential")
		}
		cred, err := store.GetCredential(asset.CredentialID)
		if err != nil {
			return "", "", "", "", fmt.Errorf("load credential %s: %w", asset.CredentialID, err)
		}
		secret, err = r.decrypt(cred.SecretEnc)
		if err != nil {
			return "", "", "", "", fmt.Errorf("decrypt credential secret: %w", err)
		}
		passphrase, err = r.decrypt(cred.PassphraseEnc)
		if err != nil {
			return "", "", "", "", fmt.Errorf("decrypt credential passphrase: %w", err)
		}
		return cred.Username, cred.AuthType, secret, passphrase, nil
	}

	secret, err = r.decrypt(asset.SecretEnc)
	if err != nil {
		return "", "", "", "", fmt.Errorf("decrypt asset secret: %w", err)
	}
	passphrase, err = r.decrypt(asset.PassphraseEnc)
	if err != nil {
		return "", "", "", "", fmt.Errorf("decrypt asset passphrase: %w", err)
	}
	return asset.Username, asset.AuthType, secret, passphrase, nil
}

// ResolveSSHHops parses and decrypts all hops of an SSHGateway.
func (r *Router) ResolveSSHHops(gw *model.SSHGateway) ([]ResolvedHop, error) {
	if gw == nil {
		return nil, errors.New("ssh gateway is nil")
	}

	hops := gw.Hops
	if len(hops) == 0 {
		var err error
		hops, err = gw.ParseHops()
		if err != nil {
			return nil, fmt.Errorf("parse ssh gateway hops: %w", err)
		}
	}
	if len(hops) == 0 {
		return nil, fmt.Errorf("ssh gateway %q has no hops configured", gw.Name)
	}

	resolved := make([]ResolvedHop, 0, len(hops))
	for i, h := range hops {
		secret := h.Secret
		if h.SecretEnc != "" {
			var err error
			secret, err = r.decrypt(h.SecretEnc)
			if err != nil {
				return nil, fmt.Errorf("decrypt hop %d secret: %w", i+1, err)
			}
		}
		passphrase := h.Passphrase
		if h.PassphraseEnc != "" {
			var err error
			passphrase, err = r.decrypt(h.PassphraseEnc)
			if err != nil {
				return nil, fmt.Errorf("decrypt hop %d passphrase: %w", i+1, err)
			}
		}
		port := h.Port
		if port <= 0 {
			port = 22
		}
		authType := h.AuthType
		if authType == "" {
			authType = model.AuthTypePassword
		}
		resolved = append(resolved, ResolvedHop{
			Name:       h.Name,
			Host:       h.Host,
			Port:       port,
			AuthType:   authType,
			Username:   h.Username,
			Secret:     secret,
			Passphrase: passphrase,
		})
	}
	return resolved, nil
}

// Dial connects to the target asset according to its configured GatewayType:
// direct, security_gateway, ssh_gateway, or hybrid (security_gateway -> ssh_gateway).
// Returns the established net.Conn, a cleanup function, a human-readable gateway name, and any error.
func (r *Router) Dial(ctx context.Context, asset *model.Asset, store StoreReader) (net.Conn, func(), string, error) {
	if asset == nil {
		return nil, nil, "", errors.New("asset is nil")
	}
	targetAddr := net.JoinHostPort(asset.Host, strconv.Itoa(asset.Port))

	switch asset.GatewayType {
	case "", model.GatewayTypeDirect:
		d := &net.Dialer{Timeout: defaultDialTimeout}
		conn, err := d.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, nil, "Direct", err
		}
		return conn, func() {}, "Direct", nil

	case model.GatewayTypeSecurity:
		if r.Hub == nil {
			return nil, nil, "", errors.New("security gateway hub is not configured")
		}
		if asset.SecurityGatewayID == "" {
			return nil, nil, "", errors.New("asset has no security_gateway_id configured")
		}
		gwName := asset.SecurityGatewayID
		if store != nil {
			if sg, err := store.GetSecurityGateway(asset.SecurityGatewayID); err == nil && sg != nil && sg.Name != "" {
				gwName = sg.Name
			}
		}
		conn, err := r.Hub.DialViaAgent(ctx, asset.SecurityGatewayID, "tcp", targetAddr)
		if err != nil {
			return nil, nil, gwName, err
		}
		return conn, func() {}, gwName, nil

	case model.GatewayTypeSSH:
		if store == nil {
			return nil, nil, "", errors.New("store is required to resolve ssh gateway")
		}
		if asset.SSHGatewayID == "" {
			return nil, nil, "", errors.New("asset has no ssh_gateway_id configured")
		}
		gw, err := store.GetSSHGateway(asset.SSHGatewayID)
		if err != nil {
			return nil, nil, "", fmt.Errorf("load ssh gateway %s: %w", asset.SSHGatewayID, err)
		}
		hops, err := r.ResolveSSHHops(gw)
		if err != nil {
			return nil, nil, gw.Name, err
		}

		var baseDial DialFunc
		gwName := gw.Name
		if gw.SecurityGatewayID != "" {
			if r.Hub == nil {
				return nil, nil, gwName, errors.New("security gateway hub is not configured for hybrid ssh gateway")
			}
			secID := gw.SecurityGatewayID
			baseDial = func(dctx context.Context, network, addr string) (net.Conn, error) {
				return r.Hub.DialViaAgent(dctx, secID, network, addr)
			}
			if sg, err := store.GetSecurityGateway(secID); err == nil && sg != nil && sg.Name != "" {
				gwName = sg.Name + " -> " + gw.Name
			}
		}

		conn, cleanup, err := DialSSHChain(ctx, hops, baseDial, targetAddr)
		if err != nil {
			return nil, nil, gwName, err
		}
		return conn, cleanup, gwName, nil

	default:
		return nil, nil, "", fmt.Errorf("unsupported gateway type: %q", asset.GatewayType)
	}
}

// TestSSHGateway tests connectivity through every hop of an SSHGateway (including
// routing Hop 1 through its parent SecurityGateway when configured).
func (r *Router) TestSSHGateway(ctx context.Context, gw *model.SSHGateway, store StoreReader) ([]HopTestResult, error) {
	hops, err := r.ResolveSSHHops(gw)
	if err != nil {
		return nil, err
	}

	var baseDial DialFunc
	if gw.SecurityGatewayID != "" {
		if r.Hub == nil {
			return nil, errors.New("security gateway hub is not configured")
		}
		secID := gw.SecurityGatewayID
		baseDial = func(dctx context.Context, network, addr string) (net.Conn, error) {
			return r.Hub.DialViaAgent(dctx, secID, network, addr)
		}
	}

	return TestSSHChain(ctx, hops, baseDial)
}

func (r *Router) decrypt(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if r.Cipher == nil {
		return encoded, nil
	}
	return r.Cipher.Decrypt(encoded)
}
