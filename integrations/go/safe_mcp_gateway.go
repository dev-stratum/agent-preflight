package integrations

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type GatewayConfig struct {
	AllowedIssuer string
	SigningKey    []byte
	Timeout       time.Duration
}

type SafeMcpGateway struct {
	cfg    GatewayConfig
	client *http.Client
}

func NewSafeMcpGateway(cfg GatewayConfig) (*SafeMcpGateway, error) {
	if cfg.AllowedIssuer == "" || !strings.HasPrefix(cfg.AllowedIssuer, "https://") {
		return nil, errors.New("issuer must be an explicit HTTPS URL")
	}
	if len(cfg.SigningKey) < 16 {
		return nil, errors.New("signing key must be at least 16 bytes")
	}
	wait := cfg.Timeout
	if wait <= 0 {
		wait = 15 * time.Second
	}
	return &SafeMcpGateway{
		cfg:    cfg,
		client: &http.Client{Timeout: wait},
	}, nil
}

func (g *SafeMcpGateway) ValidateOAuthIssuer(callbackIssuer string) error {
	if callbackIssuer == "" {
		return errors.New("missing RFC 9207 iss parameter")
	}
	if callbackIssuer != g.cfg.AllowedIssuer {
		return fmt.Errorf("unexpected issuer %q", callbackIssuer)
	}
	return nil
}

func (g *SafeMcpGateway) SignStateHandle(principal string, nonce string) string {
	mac := hmac.New(sha256.New, g.cfg.SigningKey)
	_, _ = mac.Write([]byte(principal))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

func (g *SafeMcpGateway) VerifyStateHandle(principal string, nonce string, token string) bool {
	expected := g.SignStateHandle(principal, nonce)
	return hmac.Equal([]byte(expected), []byte(token))
}

func (g *SafeMcpGateway) ForwardStatelessCall(ctx context.Context, rawTarget string, rpc map[string]any) (int, error) {
	parsed, err := url.Parse(rawTarget)
	if err != nil {
		return 0, fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if parsed.Scheme != "https" || parsed.Host == "" {
		return 0, errors.New("stateless MCP endpoint must use HTTPS")
	}
	encoded, err := json.Marshal(rpc)
	if err != nil {
		return 0, fmt.Errorf("encode RPC: %w", err)
	}
	callCtx, cancel := context.WithTimeout(ctx, g.client.Timeout)
	defer cancel()

	outbound, err := http.NewRequestWithContext(callCtx, http.MethodPost, parsed.String(), bytes.NewReader(encoded))
	if err != nil {
		return 0, fmt.Errorf("create RPC: %w", err)
	}
	outbound.Header.Set("Content-Type", "application/json")
	outbound.Header.Set("MCP-Protocol-Version", "2026-07-28")

	resp, err := g.client.Do(outbound)
	if err != nil {
		return 0, fmt.Errorf("send RPC: %w", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
