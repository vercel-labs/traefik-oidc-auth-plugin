package traefik_oidc_auth_plugin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/httprc/v3/errsink"
	"github.com/lestrrat-go/jwx/v4/jwk"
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
	GetKey(ctx context.Context, kid string) (jwk.Key, error)
	Refresh(ctx context.Context) error
}

type jwksHTTPClient struct {
	client *http.Client
}

func (c jwksHTTPClient) Do(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", userAgent)
	return c.client.Do(req)
}

type refreshRound struct {
	done chan struct{}
	err  error
}

type jwksCache struct {
	ctx         context.Context
	log         *slog.Logger
	endpoint    string
	minInterval time.Duration

	ctrl     httprc.Controller
	resource *httprc.ResourceBase[jwk.Set]

	refreshMu   sync.Mutex
	lastRefresh time.Time
	inFlight    *refreshRound
}

func newJWKSCache(ctx context.Context, client *http.Client, log *slog.Logger, endpoint string) (*jwksCache, error) {
	return newJWKSCacheWithMinInterval(ctx, client, log, endpoint, minRefreshInterval)
}

func newJWKSCacheWithMinInterval(ctx context.Context, client *http.Client, log *slog.Logger, endpoint string, minInterval time.Duration) (*jwksCache, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if client == nil {
		client = http.DefaultClient
	}
	if minInterval <= 0 {
		minInterval = minRefreshInterval
	}

	timeout := requestTimeout
	if client.Timeout > 0 && client.Timeout < timeout {
		timeout = client.Timeout
	}
	wrappedClient := &http.Client{
		Transport:     client.Transport,
		CheckRedirect: client.CheckRedirect,
		Jar:           client.Jar,
		Timeout:       timeout,
	}

	c := &jwksCache{
		ctx:         ctx,
		log:         log,
		endpoint:    endpoint,
		minInterval: minInterval,
	}

	rcClient := httprc.NewClient(
		httprc.WithHTTPClient(jwksHTTPClient{client: wrappedClient}),
		httprc.WithWorkers(1),
		httprc.WithWhitelist(httprc.NewMapWhitelist().Add(endpoint)),
		httprc.WithErrorSink(errsink.NewFunc(func(_ context.Context, err error) {
			log.Warn("Background JWKS refresh failed", slog.Any("error", err))
		})),
	)

	ctrl, err := rcClient.Start(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to start httprc controller: %w", err)
	}

	res, err := httprc.NewResource[jwk.Set](
		endpoint,
		httprc.TransformFunc[jwk.Set](c.transformResponse),
		httprc.WithMinInterval(minInterval),
	)
	if err != nil {
		_ = ctrl.Shutdown(time.Second)
		return nil, fmt.Errorf("failed to create JWKS resource: %w", err)
	}

	// Defer automatic background polling until after the initial synchronous Refresh(ctx)
	// so startup fetch errors surface directly instead of racing an async worker sync.
	res.SetNext(time.Now().Add(minInterval))
	err = ctrl.Add(ctx, res, httprc.WithWaitReady(false))
	if err != nil {
		_ = ctrl.Shutdown(time.Second)
		return nil, fmt.Errorf("failed to register JWKS resource: %w", err)
	}

	c.ctrl = ctrl
	c.resource = res
	return c, nil
}

func (c *jwksCache) Close() error {
	if c == nil || c.ctrl == nil {
		return nil
	}

	return c.ctrl.Shutdown(time.Second)
}

func (c *jwksCache) GetKey(ctx context.Context, kid string) (jwk.Key, error) {
	if kid == "" {
		return nil, errors.New("kid is empty")
	}

	// Fast path: lock-free read of the current httprc-cached JWK Set
	set := c.resource.Resource()
	if set != nil {
		key, ok := set.LookupKeyID(kid)
		if ok {
			return key, nil
		}
	}

	// Slow path: key ID not in cache (initial load or key rotation)
	err := c.Refresh(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh JWKS: %w", err)
	}

	set = c.resource.Resource()
	if set != nil {
		key, ok := set.LookupKeyID(kid)
		if ok {
			return key, nil
		}
	}

	return nil, fmt.Errorf("key with kid %s not found after refresh", kid)
}

// Refresh forces an immediate, single-flight JWKS refresh via httprc, subject to minInterval cooldown.
func (c *jwksCache) Refresh(ctx context.Context) error {
	c.refreshMu.Lock()

	if c.inFlight != nil {
		round := c.inFlight
		c.refreshMu.Unlock()

		select {
		case <-round.done:
			return round.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if !c.lastRefresh.IsZero() && time.Since(c.lastRefresh) < c.minInterval {
		c.refreshMu.Unlock()
		return ErrRefreshTooSoon
	}

	round := &refreshRound{
		done: make(chan struct{}),
	}
	c.inFlight = round
	c.refreshMu.Unlock()

	go func() {
		rErr := c.ctrl.Refresh(c.ctx, c.endpoint)

		c.refreshMu.Lock()
		round.err = rErr
		c.inFlight = nil
		close(round.done)
		c.refreshMu.Unlock()
	}()

	select {
	case <-round.done:
		return round.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *jwksCache) transformResponse(_ context.Context, res *http.Response) (jwk.Set, error) {
	body, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read JWKS response body: %w", err)
	}
	if len(body) > maxJWKSResponseBytes {
		return nil, fmt.Errorf("JWKS response exceeds maximum size of %d bytes", maxJWKSResponseBytes)
	}

	set, err := parseAndFilterJWKS(body, c.log)
	if err != nil {
		return nil, err
	}

	c.refreshMu.Lock()
	c.lastRefresh = time.Now()
	c.refreshMu.Unlock()

	c.log.Info("Updated cached JWKS")
	return set, nil
}
