package traefik_oidc_auth_plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

const (
	// Minimum interval for refreshing the JWKS
	minRefreshInterval = 10 * time.Minute
	// Timeout for network requests
	requestTimeout = 10 * time.Second
	// Maximum size of JWKS response body
	maxJWKSResponseBytes = 1 << 20 // 1MB
	// User agent for network requests
	userAgent = "traefik-vercel-auth/1"
)

var ErrRefreshTooSoon = errors.New("last refresh was too soon")

type JWKSCache interface {
	GetPublicKey(ctx context.Context, kid string) (*VerificationKey, error)
	Refresh(ctx context.Context) error
}

type jwksCache struct {
	log      *slog.Logger
	client   *http.Client
	endpoint string

	cache       map[string]*VerificationKey
	mu          sync.RWMutex
	lastRefresh time.Time
	refreshMu   sync.Mutex
	refreshing  bool
	refreshCh   chan struct{}
}

func (c *jwksCache) GetPublicKey(ctx context.Context, kid string) (*VerificationKey, error) {
	if kid == "" {
		return nil, errors.New("kid is empty")
	}

	// Check if we have a cached value
	c.mu.RLock()
	pk, ok := c.cache[kid]
	c.mu.RUnlock()
	if ok && pk != nil {
		return pk, nil
	}

	// Try refreshing - ensure only one refresh is in flight
	err := c.Refresh(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh JWKS: %w", err)
	}

	// Check cache again after refresh
	c.mu.RLock()
	pk, ok = c.cache[kid]
	c.mu.RUnlock()
	if ok && pk != nil {
		return pk, nil
	}

	return nil, fmt.Errorf("key with kid %s not found after refresh", kid)
}

// Refresh the cached data, ensuring only one operation is in flight at a time
// Multiple callers will wait for the same Refresh to complete
func (c *jwksCache) Refresh(ctx context.Context) error {
	c.refreshMu.Lock()

	// If a refresh is already in progress, wait for it
	if c.refreshing {
		refreshCh := c.refreshCh
		c.refreshMu.Unlock()

		// Wait for the in-flight refresh to complete or context to be cancelled
		select {
		case <-refreshCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// Start a new refresh
	c.refreshing = true
	c.refreshCh = make(chan struct{})
	refreshCh := c.refreshCh
	c.refreshMu.Unlock()

	// Perform the actual refresh
	err := c.doRefresh(ctx)

	// Mark refresh as complete and notify all waiters
	c.refreshMu.Lock()
	c.refreshing = false
	close(refreshCh)
	c.refreshMu.Unlock()

	return err
}

func (c *jwksCache) doRefresh(ctx context.Context) error {
	// If the last refresh's too recent, return
	c.refreshMu.Lock()
	lastRefresh := c.lastRefresh
	c.refreshMu.Unlock()
	if !lastRefresh.IsZero() && time.Since(lastRefresh) < minRefreshInterval {
		return ErrRefreshTooSoon
	}

	// Fetch the latest keys
	keys, err := c.fetchJWKS(ctx)
	if err != nil {
		return fmt.Errorf("failed to retrieve JWKS: %w", err)
	}

	// Update cache with write lock
	c.mu.Lock()
	c.cache = keys
	c.mu.Unlock()

	c.refreshMu.Lock()
	c.lastRefresh = time.Now()
	c.refreshMu.Unlock()

	c.log.Info("Updated cached JWKS")
	return nil
}

// fetchJWKS fetches the JWKS from the configured endpoint
func (c *jwksCache) fetchJWKS(ctx context.Context) (map[string]*VerificationKey, error) {
	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request for JWKS: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)

	res, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer res.Body.Close() //nolint:errcheck

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned status %d", res.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read JWKS response body: %w", err)
	}
	if len(body) > maxJWKSResponseBytes {
		return nil, fmt.Errorf("JWKS response exceeds maximum size of %d bytes", maxJWKSResponseBytes)
	}

	var jwks JWKS
	err = json.Unmarshal(body, &jwks)
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWKS: %w", err)
	}

	keys := make(map[string]*VerificationKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kid == "" {
			c.log.Warn("Skipping key without kid")
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			c.log.Warn("Skipping key with use not 'sig'", slog.String("kid", k.Kid), slog.String("use", k.Use))
			continue
		}

		vk, err := k.ToVerificationKey()
		if err != nil {
			c.log.Warn("Skipping unsupported or invalid public key",
				slog.String("kid", k.Kid),
				slog.String("kty", k.Kty),
				slog.String("alg", k.Alg),
				slog.Any("error", err),
			)
			continue
		}

		keys[k.Kid] = vk
	}

	if len(keys) == 0 {
		return nil, errors.New("JWKS response contained no valid verification keys")
	}

	return keys, nil
}
