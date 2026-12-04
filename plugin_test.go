package traefik_oidc_auth_plugin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// mockJWKSCache implements JWKSCache interface for testing
type mockJWKSCache struct {
	keys           map[string]jwk.Key
	refreshed      bool
	errorOnGet     error
	errorOnRefresh error
	getCalls       atomic.Int32
}

func newMockJWKSCache() *mockJWKSCache {
	return &mockJWKSCache{
		keys: make(map[string]jwk.Key),
	}
}

func (m *mockJWKSCache) GetKey(_ context.Context, kid string) (jwk.Key, error) {
	m.getCalls.Add(1)

	if m.errorOnGet != nil {
		return nil, m.errorOnGet
	}

	key, exists := m.keys[kid]
	if !exists {
		return nil, fmt.Errorf("key with kid %s not found", kid)
	}
	return key, nil
}

func (m *mockJWKSCache) Refresh(_ context.Context) error {
	if m.errorOnRefresh != nil {
		return m.errorOnRefresh
	}
	m.refreshed = true
	return nil
}

func (m *mockJWKSCache) AddKey(kid string, publicKey crypto.PublicKey) {
	k, err := jwk.Import[jwk.Key](publicKey)
	if err != nil {
		panic(fmt.Sprintf("failed to import public key: %v", err))
	}

	err = k.Set(jwk.KeyIDKey, kid)
	if err != nil {
		panic(fmt.Sprintf("failed to set kid: %v", err))
	}

	m.keys[kid] = k
}

func (m *mockJWKSCache) AddKeyWithAlg(kid string, publicKey crypto.PublicKey, alg string) {
	k, err := jwk.Import[jwk.Key](publicKey)
	if err != nil {
		panic(fmt.Sprintf("failed to import public key: %v", err))
	}

	err = k.Set(jwk.KeyIDKey, kid)
	if err != nil {
		panic(fmt.Sprintf("failed to set kid: %v", err))
	}

	if alg != "" {
		err = k.Set(jwk.AlgorithmKey, alg)
		if err != nil {
			panic(fmt.Sprintf("failed to set alg: %v", err))
		}
	}

	m.keys[kid] = k
}

func (m *mockJWKSCache) GetCalls() int32 {
	return m.getCalls.Load()
}

type testClaims struct {
	Issuer    string
	Subject   string
	Audience  []string
	ExpiresAt time.Time
	IssuedAt  time.Time
}

func buildTestJWT(claims testClaims) (jwt.Token, error) {
	b := jwt.NewBuilder()
	if claims.Issuer != "" {
		b = b.Issuer(claims.Issuer)
	}
	if claims.Subject != "" {
		b = b.Subject(claims.Subject)
	}
	if len(claims.Audience) > 0 {
		b = b.Audience(claims.Audience)
	}
	if !claims.ExpiresAt.IsZero() {
		b = b.Expiration(claims.ExpiresAt)
	}
	if !claims.IssuedAt.IsZero() {
		b = b.IssuedAt(claims.IssuedAt)
	}
	return b.Build()
}

func signTestJWT(alg jwa.SignatureAlgorithm, kid string, key any, claims testClaims) (string, error) {
	tok, err := buildTestJWT(claims)
	if err != nil {
		return "", err
	}

	if kid != "" {
		hdrs := jws.NewHeaders()
		err = hdrs.Set(jws.KeyIDKey, kid)
		if err != nil {
			return "", err
		}

		signed, err := jwt.Sign(tok, jwt.WithKey(alg, key, jws.WithProtectedHeaders(hdrs)))
		return string(signed), err
	}

	signed, err := jwt.Sign(tok, jwt.WithKey(alg, key))
	return string(signed), err
}

// testKeyPair holds RSA key pair for testing
type testKeyPair struct {
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	kid        string
}

// generateTestKeyPair generates an RSA key pair for testing
func generateTestKeyPair(kid string) (*testKeyPair, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA key: %w", err)
	}

	return &testKeyPair{
		privateKey: privateKey,
		publicKey:  &privateKey.PublicKey,
		kid:        kid,
	}, nil
}

// generateToken creates a JWT token with the given claims
func (kp *testKeyPair) generateToken(claims testClaims) (string, error) {
	return signTestJWT(jwa.RS256(), kp.kid, kp.privateKey, claims)
}

// mockNextHandler is a simple HTTP handler for testing
type mockNextHandler struct {
	called    atomic.Bool
	callCount atomic.Int32
}

func (m *mockNextHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.called.Store(true)
	m.callCount.Add(1)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("success"))
}

func TestVercelAuth_ServeHTTP(t *testing.T) {
	keyPair, err := generateTestKeyPair("test-kid")
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	mockJWKS := newMockJWKSCache()
	mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

	config := &Config{
		Issuer:      "https://oidc.vercel.com/test-team",
		TeamSlug:    "test-team",
		ProjectName: "test-project",
		Environment: "production",
		TokenHeader: "Authorization",
	}

	t.Run("Valid token", func(t *testing.T) {
		nextHandler := &mockNextHandler{}

		plugin := &VercelAuth{
			next:       nextHandler,
			name:       "test-plugin",
			log:        slog.New(slog.DiscardHandler),
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("Authorization", "Bearer "+tokenString)

		w := httptest.NewRecorder()
		plugin.ServeHTTP(w, req)

		if !nextHandler.called.Load() {
			t.Error("Next handler was not called")
		}

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}

		body := w.Body.String()
		if body != "success" {
			t.Errorf("Expected body 'success', got %q", body)
		}
	})

	t.Run("Missing token", func(t *testing.T) {
		nextHandler := &mockNextHandler{}

		plugin := &VercelAuth{
			next:       nextHandler,
			name:       "test-plugin",
			log:        slog.New(slog.DiscardHandler),
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		req := httptest.NewRequest("GET", "/test", nil)
		w := httptest.NewRecorder()

		plugin.ServeHTTP(w, req)

		if nextHandler.called.Load() {
			t.Error("Next handler should not have been called")
		}

		if w.Code != http.StatusUnauthorized {
			t.Errorf("Expected status 401, got %d", w.Code)
		}

		body := w.Body.String()
		if body != "Missing token" {
			t.Errorf("Expected body 'Missing token', got %q", body)
		}
	})

	t.Run("Invalid token", func(t *testing.T) {
		nextHandler := &mockNextHandler{}

		plugin := &VercelAuth{
			next:       nextHandler,
			name:       "test-plugin",
			log:        slog.New(slog.DiscardHandler),
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("Authorization", "Bearer invalid.token.here")
		w := httptest.NewRecorder()

		plugin.ServeHTTP(w, req)

		if nextHandler.called.Load() {
			t.Error("Next handler should not have been called")
		}

		if w.Code != http.StatusUnauthorized {
			t.Errorf("Expected status 401, got %d", w.Code)
		}

		body := w.Body.String()
		if body != "Invalid token" {
			t.Errorf("Expected body 'Invalid token', got %q", body)
		}
	})

	t.Run("With clock skew", func(t *testing.T) {
		nextHandler := &mockNextHandler{}

		plugin := &VercelAuth{
			next:       nextHandler,
			name:       "test-plugin",
			log:        slog.New(slog.DiscardHandler),
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now.Add(2 * time.Minute), // 2 minutes in future (within clock skew)
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("Authorization", "Bearer "+tokenString)

		w := httptest.NewRecorder()
		plugin.ServeHTTP(w, req)

		// Should succeed due to clock skew tolerance
		if !nextHandler.called.Load() {
			t.Error("Next handler was not called")
		}

		if w.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", w.Code)
		}
	})

	t.Run("Concurrent requests", func(t *testing.T) {
		nextHandler := &mockNextHandler{}

		plugin := &VercelAuth{
			name:       "test-plugin",
			log:        slog.New(slog.DiscardHandler),
			config:     config,
			jwks:       mockJWKS,
			next:       nextHandler,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		// Test multiple concurrent requests
		const numGoroutines = 5
		var wg sync.WaitGroup
		statusCodes := make([]int, numGoroutines)
		for i := range numGoroutines {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				req := httptest.NewRequest("GET", "/test", nil)
				req.Header.Set("Authorization", "Bearer "+tokenString)

				w := httptest.NewRecorder()
				plugin.ServeHTTP(w, req)

				statusCodes[i] = w.Code
			}(i)
		}
		wg.Wait()

		// Handler should have been called multiple times
		if nextHandler.callCount.Load() != numGoroutines {
			t.Errorf("Expected handler to be called %d times, but was called %d", numGoroutines, nextHandler.callCount.Load())
		}

		// Ensure all requests ended with status 200
		for i, code := range statusCodes {
			if code != http.StatusOK {
				t.Errorf("Request %d failed with code %d", i, code)
			}
		}
	})
}

func TestVercelAuth_validateToken_ExpiredToken(t *testing.T) {
	keyPair, err := generateTestKeyPair("test-kid")
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	mockJWKS := newMockJWKSCache()
	mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

	config := &Config{
		Issuer:      "https://oidc.vercel.com/test-team",
		TeamSlug:    "test-team",
		ProjectName: "test-project",
		Environment: "production",
	}

	t.Run("Expired token", func(t *testing.T) {
		plugin := &VercelAuth{
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(-time.Hour), // Expired 1 hour ago
			IssuedAt:  now.Add(-2 * time.Hour),
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Fatal("Expected error for expired token, got nil")
		}

		var expiredErr jwt.TokenExpiredError
		if !errors.As(err, &expiredErr) && !strings.Contains(err.Error(), "expired") {
			t.Errorf("Expected expired token error, got: %v", err)
		}
	})

	t.Run("Wrong issuer", func(t *testing.T) {
		plugin := &VercelAuth{
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    "https://wrong-issuer.com",
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Error("Expected error for wrong issuer, got nil")
		}
	})

	t.Run("Wrong audience", func(t *testing.T) {
		plugin := &VercelAuth{
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{"https://wrong-audience.com"},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Error("Expected error for wrong audience, got nil")
		}
	})

	t.Run("Custom audience", func(t *testing.T) {
		customConfig := &Config{
			Issuer:      config.Issuer,
			TeamSlug:    config.TeamSlug,
			ProjectName: config.ProjectName,
			Environment: config.Environment,
			TokenHeader: config.TokenHeader,
			Audience:    "sts.amazonaws.com",
		}

		plugin := &VercelAuth{
			config:     customConfig,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()

		validClaims := testClaims{
			Issuer:    customConfig.Issuer,
			Subject:   customConfig.Subject(),
			Audience:  []string{customConfig.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		validToken, err := keyPair.generateToken(validClaims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), validToken)
		if err != nil {
			t.Errorf("Expected custom audience token to be valid, got: %v", err)
		}

		defaultClaims := testClaims{
			Issuer:    customConfig.Issuer,
			Subject:   customConfig.Subject(),
			Audience:  []string{"https://vercel.com/" + customConfig.TeamSlug},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		defaultToken, err := keyPair.generateToken(defaultClaims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), defaultToken)
		if err == nil {
			t.Error("Expected default audience token to be rejected when a custom audience is configured, got nil")
		}
	})

	t.Run("Wrong subject", func(t *testing.T) {
		plugin := &VercelAuth{
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   "wrong-subject",
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Error("Expected error for wrong subject, got nil")
		}
	})

	t.Run("Missing key id", func(t *testing.T) {
		plugin := &VercelAuth{
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		// Sign without kid in header
		tokenString, err := signTestJWT(jwa.RS256(), "", keyPair.privateKey, claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Fatal("Expected error for missing kid, got nil")
		}
		if !strings.Contains(err.Error(), "missing kid") {
			t.Errorf("Expected error to contain 'missing kid', got: %v", err)
		}
	})

	t.Run("Key not found", func(t *testing.T) {
		plugin := &VercelAuth{
			config:     config,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
			jwks:       newMockJWKSCache(),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Fatal("Expected error for key not found, got nil")
		}
		if !strings.Contains(err.Error(), "not found") {
			t.Errorf("Expected error to contain 'not found', got: %v", err)
		}
	})

	t.Run("JWKSCache error", func(t *testing.T) {
		failingJWKS := newMockJWKSCache()
		failingJWKS.errorOnGet = errors.New("JWKS cache error")

		plugin := &VercelAuth{
			config:     config,
			jwks:       failingJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Fatal("Expected error from JWKS cache, got nil")
		}
		if !strings.Contains(err.Error(), "failed to get public key") {
			t.Errorf("Expected error to contain 'failed to get public key', got: %v", err)
		}
	})
}

func TestPatternMatches(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		value   string
		want    bool
	}{
		{
			name:    "exact match",
			pattern: "test-project",
			value:   "test-project",
			want:    true,
		},
		{
			name:    "exact mismatch",
			pattern: "test-project",
			value:   "other-project",
			want:    false,
		},
		{
			name:    "full wildcard",
			pattern: "*",
			value:   "any-project",
			want:    true,
		},
		{
			name:    "prefix match",
			pattern: "test-*",
			value:   "test-project",
			want:    true,
		},
		{
			name:    "prefix mismatch",
			pattern: "test-*",
			value:   "prod-project",
			want:    false,
		},
		{
			name:    "alternative first match",
			pattern: "foo|bar",
			value:   "foo",
			want:    true,
		},
		{
			name:    "alternative second match",
			pattern: "foo|bar",
			value:   "bar",
			want:    true,
		},
		{
			name:    "alternative mismatch",
			pattern: "foo|bar",
			value:   "baz",
			want:    false,
		},
		{
			name:    "alternative prefix match",
			pattern: "fo*|ba*",
			value:   "basket",
			want:    true,
		},
		{
			name:    "alternative prefix mismatch",
			pattern: "fo*|ba*",
			value:   "qux",
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := patternMatches(tt.pattern, tt.value)
			if got != tt.want {
				t.Fatalf("patternMatches(%q, %q) = %v, want %v", tt.pattern, tt.value, got, tt.want)
			}
		})
	}
}

func TestConfig_Audience(t *testing.T) {
	t.Run("default audience", func(t *testing.T) {
		config := Config{TeamSlug: "test-team"}

		got := config.TokenAudience()
		if got != "https://vercel.com/test-team" {
			t.Errorf("Expected default audience, got %q", got)
		}

		if config.HasCustomAudience() {
			t.Error("Expected HasCustomAudience to be false")
		}
	})

	t.Run("custom audience", func(t *testing.T) {
		config := Config{TeamSlug: "test-team", Audience: "sts.amazonaws.com"}

		got := config.TokenAudience()
		if got != "sts.amazonaws.com" {
			t.Errorf("Expected custom audience, got %q", got)
		}

		if !config.HasCustomAudience() {
			t.Error("Expected HasCustomAudience to be true")
		}
	})
}

func TestConfig_Validate_Issuer(t *testing.T) {
	newConfig := func(issuer string) *Config {
		return &Config{
			Issuer:      issuer,
			TeamSlug:    "test-team",
			ProjectName: "test-project",
			Environment: "production",
		}
	}

	tests := []struct {
		name       string
		issuer     string
		wantIssuer string
	}{
		{"unset defaults to team issuer", "", "https://oidc.vercel.com/test-team"},
		{"global alias", "global", "https://oidc.vercel.com"},
		{"team alias", "team", "https://oidc.vercel.com/test-team"},
		{"explicit issuer", "https://oidc.vercel.com/other", "https://oidc.vercel.com/other"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := newConfig(tt.issuer)
			err := config.Validate()
			if err != nil {
				t.Fatalf("Validate() returned error: %v", err)
			}
			if config.Issuer != tt.wantIssuer {
				t.Errorf("Expected issuer %q, got %q", tt.wantIssuer, config.Issuer)
			}
			wantJWKS := tt.wantIssuer + "/.well-known/jwks"
			if config.JWKSEndpoint != wantJWKS {
				t.Errorf("Expected JWKS endpoint %q, got %q", wantJWKS, config.JWKSEndpoint)
			}
		})
	}
}

func TestConfig_Validate_SecurityChecks(t *testing.T) {
	tests := []struct {
		name        string
		config      Config
		shouldError bool
	}{
		{
			name: "valid config with underscores and hyphens in teamSlug",
			config: Config{
				TeamSlug:    "my_team-123",
				ProjectName: "my-project",
				Environment: "production",
			},
			shouldError: false,
		},
		{
			name: "rejects teamSlug with path traversal",
			config: Config{
				TeamSlug:    "../other-team",
				ProjectName: "my-project",
				Environment: "production",
			},
			shouldError: true,
		},
		{
			name: "rejects teamSlug with slash",
			config: Config{
				TeamSlug:    "team/sub",
				ProjectName: "my-project",
				Environment: "production",
			},
			shouldError: true,
		},
		{
			name: "rejects teamSlug with colon",
			config: Config{
				TeamSlug:    "team:project:injected",
				ProjectName: "my-project",
				Environment: "production",
			},
			shouldError: true,
		},
		{
			name: "rejects teamSlug with query string",
			config: Config{
				TeamSlug:    "team?foo=bar",
				ProjectName: "my-project",
				Environment: "production",
			},
			shouldError: true,
		},
		{
			name: "rejects http issuer",
			config: Config{
				Issuer:      "http://oidc.vercel.com/test-team",
				TeamSlug:    "test-team",
				ProjectName: "my-project",
				Environment: "production",
			},
			shouldError: true,
		},
		{
			name: "rejects http jwksEndpoint",
			config: Config{
				TeamSlug:     "test-team",
				ProjectName:  "my-project",
				Environment:  "production",
				JWKSEndpoint: "http://oidc.vercel.com/test-team/.well-known/jwks",
			},
			shouldError: true,
		},
		{
			name: "rejects jwksEndpoint with userinfo",
			config: Config{
				TeamSlug:     "test-team",
				ProjectName:  "my-project",
				Environment:  "production",
				JWKSEndpoint: "https://user:pass@oidc.vercel.com/.well-known/jwks",
			},
			shouldError: true,
		},
		{
			name: "rejects jwksEndpoint with query parameters",
			config: Config{
				TeamSlug:     "test-team",
				ProjectName:  "my-project",
				Environment:  "production",
				JWKSEndpoint: "https://oidc.vercel.com/.well-known/jwks?foo=bar",
			},
			shouldError: true,
		},
		{
			name: "rejects jwksEndpoint with relative path segments",
			config: Config{
				TeamSlug:     "test-team",
				ProjectName:  "my-project",
				Environment:  "production",
				JWKSEndpoint: "https://oidc.vercel.com/test-team/../other/.well-known/jwks",
			},
			shouldError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.config
			err := cfg.Validate()
			if tt.shouldError && err == nil {
				t.Fatalf("Expected Validate() to fail for %s, got nil", tt.name)
			}
			if !tt.shouldError && err != nil {
				t.Fatalf("Expected Validate() to succeed for %s, got: %v", tt.name, err)
			}
		})
	}
}

func TestConfig_subjectMatches(t *testing.T) {
	subject := func(teamSlug, projectName, environment string) string {
		return fmt.Sprintf("owner:%s:project:%s:environment:%s", teamSlug, projectName, environment)
	}

	config := Config{
		TeamSlug:    "test-team",
		ProjectName: "web*|api",
		Environment: "prod*|preview",
	}

	tests := []struct {
		name    string
		subject string
		want    bool
	}{
		{
			name:    "project prefix and environment prefix match",
			subject: subject("test-team", "web-dashboard", "production"),
			want:    true,
		},
		{
			name:    "project alternative and environment exact match",
			subject: subject("test-team", "api", "preview"),
			want:    true,
		},
		{
			name:    "team slug stays exact",
			subject: subject("test-team-preview", "web-dashboard", "production"),
			want:    false,
		},
		{
			name:    "project mismatch",
			subject: subject("test-team", "admin", "production"),
			want:    false,
		},
		{
			name:    "environment mismatch",
			subject: subject("test-team", "web-dashboard", "development"),
			want:    false,
		},
		{
			name:    "malformed subject",
			subject: "wrong-subject",
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := config.subjectMatches(tt.subject)
			if got != tt.want {
				t.Fatalf("subjectMatches(%q) = %v, want %v", tt.subject, got, tt.want)
			}
		})
	}
}

func TestVercelAuth_validateToken_SubjectPatterns(t *testing.T) {
	keyPair, err := generateTestKeyPair("test-kid")
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	mockJWKS := newMockJWKSCache()
	mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

	subject := func(teamSlug, projectName, environment string) string {
		return fmt.Sprintf("owner:%s:project:%s:environment:%s", teamSlug, projectName, environment)
	}

	tests := []struct {
		name          string
		projectName   string
		environment   string
		tokenProject  string
		tokenEnv      string
		shouldSucceed bool
	}{
		{
			name:          "full environment wildcard",
			projectName:   "test-*",
			environment:   "*",
			tokenProject:  "test-project",
			tokenEnv:      "staging",
			shouldSucceed: true,
		},
		{
			name:          "exact alternatives",
			projectName:   "foo|bar",
			environment:   "production|preview",
			tokenProject:  "bar",
			tokenEnv:      "preview",
			shouldSucceed: true,
		},
		{
			name:          "prefix alternatives",
			projectName:   "fo*|ba*",
			environment:   "prod*",
			tokenProject:  "basket",
			tokenEnv:      "production",
			shouldSucceed: true,
		},
		{
			name:          "project pattern mismatch",
			projectName:   "fo*|ba*",
			environment:   "prod*",
			tokenProject:  "qux",
			tokenEnv:      "production",
			shouldSucceed: false,
		},
		{
			name:          "environment pattern mismatch",
			projectName:   "*",
			environment:   "prod*",
			tokenProject:  "any-project",
			tokenEnv:      "development",
			shouldSucceed: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				Issuer:      "https://oidc.vercel.com/test-team",
				TeamSlug:    "test-team",
				ProjectName: tt.projectName,
				Environment: tt.environment,
			}

			plugin := &VercelAuth{
				config:     config,
				jwks:       mockJWKS,
				tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
			}

			now := time.Now()
			claims := testClaims{
				Issuer:    config.Issuer,
				Subject:   subject(config.TeamSlug, tt.tokenProject, tt.tokenEnv),
				Audience:  []string{config.TokenAudience()},
				ExpiresAt: now.Add(time.Hour),
				IssuedAt:  now,
			}

			tokenString, err := keyPair.generateToken(claims)
			if err != nil {
				t.Fatalf("Failed to generate token: %v", err)
			}

			err = plugin.validateToken(t.Context(), tokenString)
			if tt.shouldSucceed && err != nil {
				t.Fatalf("Expected validation to succeed, got error: %v", err)
			}
			if !tt.shouldSucceed && err == nil {
				t.Fatal("Expected validation to fail, got nil")
			}
		})
	}
}

func TestVercelAuth_validateToken_Cache(t *testing.T) {
	keyPair, err := generateTestKeyPair("test-kid")
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	config := &Config{
		Issuer:      "https://oidc.vercel.com/test-team",
		TeamSlug:    "test-team",
		ProjectName: "test-project",
		Environment: "production",
	}

	newToken := func(ttl time.Duration) string {
		t.Helper()

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   config.Subject(),
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(ttl),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		return tokenString
	}

	t.Run("cache hit skips revalidation", func(t *testing.T) {
		mockJWKS := newMockJWKSCache()
		mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

		plugin := &VercelAuth{
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		tokenString := newToken(time.Hour)

		err := plugin.validateToken(t.Context(), tokenString)
		if err != nil {
			t.Fatalf("Expected first validation to succeed, got error: %v", err)
		}

		if mockJWKS.GetCalls() != 1 {
			t.Fatalf("Expected 1 JWKS key lookup after first validation, got %d", mockJWKS.GetCalls())
		}

		mockJWKS.errorOnGet = errors.New("JWKS cache error")

		err = plugin.validateToken(t.Context(), tokenString)
		if err != nil {
			t.Fatalf("Expected cached validation to succeed, got error: %v", err)
		}

		if mockJWKS.GetCalls() != 1 {
			t.Fatalf("Expected cached validation to avoid JWKS lookup, got %d calls", mockJWKS.GetCalls())
		}
	})

	t.Run("expired cache entry revalidates token", func(t *testing.T) {
		mockJWKS := newMockJWKSCache()
		mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

		plugin := &VercelAuth{
			config:     config,
			jwks:       mockJWKS,
			tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
		}

		tokenString := newToken(time.Hour)

		err := plugin.validateToken(t.Context(), tokenString)
		if err != nil {
			t.Fatalf("Expected first validation to succeed, got error: %v", err)
		}

		tokenHash := validatedTokenCacheKey(tokenString)
		plugin.tokenCache.put(tokenHash, time.Now().Add(-time.Second))

		mockJWKS.errorOnGet = errors.New("JWKS cache error")

		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Fatal("Expected validation to fail after cache expiry, got nil")
		}
		if !strings.Contains(err.Error(), "failed to get public key") {
			t.Fatalf("Expected public key fetch error, got: %v", err)
		}
		if mockJWKS.GetCalls() != 2 {
			t.Fatalf("Expected second validation attempt after cache expiry, got %d JWKS calls", mockJWKS.GetCalls())
		}
	})

	t.Run("cache ttl is min(token ttl, 5 minutes)", func(t *testing.T) {
		tests := []struct {
			name     string
			tokenTTL time.Duration
			wantTTL  time.Duration
		}{
			{
				name:     "long-lived token uses 5 minute cap",
				tokenTTL: 30 * time.Minute,
				wantTTL:  maxValidatedTokenCacheTTL,
			},
			{
				name:     "short-lived token uses token ttl",
				tokenTTL: 2 * time.Minute,
				wantTTL:  2 * time.Minute,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				mockJWKS := newMockJWKSCache()
				mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

				plugin := &VercelAuth{
					config:     config,
					jwks:       mockJWKS,
					tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
				}

				tokenString := newToken(tt.tokenTTL)
				before := time.Now()

				err := plugin.validateToken(t.Context(), tokenString)
				if err != nil {
					t.Fatalf("Expected validation to succeed, got error: %v", err)
				}

				after := time.Now()
				tokenHash := validatedTokenCacheKey(tokenString)
				plugin.tokenCache.mu.Lock()
				entry, ok := plugin.tokenCache.entries[tokenHash]
				plugin.tokenCache.mu.Unlock()

				if !ok {
					t.Fatal("Expected token to be cached after successful validation")
				}

				minExpected := before.Add(tt.wantTTL).Add(-2 * time.Second)
				maxExpected := after.Add(tt.wantTTL).Add(2 * time.Second)
				if entry.expiresAt.Before(minExpected) || entry.expiresAt.After(maxExpected) {
					t.Fatalf("Expected cache expiry around %v from now, got %v", tt.wantTTL, entry.expiresAt)
				}
			})
		}
	})

	t.Run("invalid token is cached for max ttl", func(t *testing.T) {
		mockJWKS := newMockJWKSCache()
		mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

		plugin := &VercelAuth{
			config:            config,
			jwks:              mockJWKS,
			tokenCache:        newTokenLRU(maxValidatedTokenCacheSize),
			invalidTokenCache: newTokenLRU(maxInvalidTokenCacheSize),
		}

		now := time.Now()
		claims := testClaims{
			Issuer:    config.Issuer,
			Subject:   "wrong-subject",
			Audience:  []string{config.TokenAudience()},
			ExpiresAt: now.Add(time.Hour),
			IssuedAt:  now,
		}

		tokenString, err := keyPair.generateToken(claims)
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		before := time.Now()
		err = plugin.validateToken(t.Context(), tokenString)
		if err == nil {
			t.Fatal("Expected invalid token error, got nil")
		}
		after := time.Now()

		tokenHash := validatedTokenCacheKey(tokenString)
		plugin.tokenCache.mu.Lock()
		_, inValidCache := plugin.tokenCache.entries[tokenHash]
		plugin.tokenCache.mu.Unlock()
		if inValidCache {
			t.Fatal("Expected invalid token not to be stored in validated tokenCache")
		}

		plugin.invalidTokenCache.mu.Lock()
		entry, ok := plugin.invalidTokenCache.entries[tokenHash]
		plugin.invalidTokenCache.mu.Unlock()

		if !ok {
			t.Fatal("Expected invalid token to be cached in invalidTokenCache")
		}

		minExpected := before.Add(maxValidatedTokenCacheTTL).Add(-2 * time.Second)
		maxExpected := after.Add(maxValidatedTokenCacheTTL).Add(2 * time.Second)
		if entry.expiresAt.Before(minExpected) || entry.expiresAt.After(maxExpected) {
			t.Fatalf("Expected invalid token cache expiry around %v from now, got %v", maxValidatedTokenCacheTTL, entry.expiresAt)
		}

		if mockJWKS.GetCalls() != 1 {
			t.Fatalf("Expected 1 JWKS lookup after first invalid validation, got %d", mockJWKS.GetCalls())
		}

		mockJWKS.errorOnGet = errors.New("JWKS cache error")

		err = plugin.validateToken(t.Context(), tokenString)
		if !errors.Is(err, errInvalidTokenCached) {
			t.Fatalf("Expected cached invalid token error %v, got %v", errInvalidTokenCached, err)
		}

		if mockJWKS.GetCalls() != 1 {
			t.Fatalf("Expected cached invalid token to avoid new JWKS lookup, got %d calls", mockJWKS.GetCalls())
		}
	})

	t.Run("invalid token cache enforces max capacity and LRU eviction", func(t *testing.T) {
		mockJWKS := newMockJWKSCache()
		mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

		plugin := &VercelAuth{
			config:            config,
			jwks:              mockJWKS,
			tokenCache:        newTokenLRU(maxValidatedTokenCacheSize),
			invalidTokenCache: newTokenLRU(maxInvalidTokenCacheSize),
		}

		for i := range maxInvalidTokenCacheSize {
			tok := fmt.Sprintf("invalid-token-%d", i)
			err = plugin.validateToken(t.Context(), tok)
			if err == nil {
				t.Fatalf("Expected error for invalid token %d", i)
			}
		}

		// Touch invalid-token-0 so it becomes most-recently-used and invalid-token-1 becomes LRU
		validationErr := plugin.validateToken(t.Context(), "invalid-token-0")
		if !errors.Is(validationErr, errInvalidTokenCached) {
			t.Fatalf("Expected cached invalid token error for token 0, got: %v", validationErr)
		}

		// Inserting one more unique invalid token should evict invalid-token-1
		validationErr = plugin.validateToken(t.Context(), "invalid-token-overflow")
		if validationErr == nil {
			t.Fatal("Expected error for overflow invalid token")
		}

		plugin.invalidTokenCache.mu.Lock()
		cacheLen := len(plugin.invalidTokenCache.entries)
		_, hasToken0 := plugin.invalidTokenCache.entries[validatedTokenCacheKey("invalid-token-0")]
		_, hasToken1 := plugin.invalidTokenCache.entries[validatedTokenCacheKey("invalid-token-1")]
		_, hasOverflow := plugin.invalidTokenCache.entries[validatedTokenCacheKey("invalid-token-overflow")]
		plugin.invalidTokenCache.mu.Unlock()

		if cacheLen != maxInvalidTokenCacheSize {
			t.Fatalf("Expected invalid token cache size %d, got %d", maxInvalidTokenCacheSize, cacheLen)
		}
		if !hasToken0 {
			t.Fatal("Expected recently accessed invalid-token-0 to remain in cache")
		}
		if hasToken1 {
			t.Fatal("Expected least-recently-used invalid-token-1 to be evicted")
		}
		if !hasOverflow {
			t.Fatal("Expected newly inserted overflow token to be in cache")
		}
	})

	t.Run("oversized token is rejected early without caching or JWKS lookup", func(t *testing.T) {
		mockJWKS := newMockJWKSCache()
		mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

		plugin := &VercelAuth{
			config:            config,
			jwks:              mockJWKS,
			tokenCache:        newTokenLRU(maxValidatedTokenCacheSize),
			invalidTokenCache: newTokenLRU(maxInvalidTokenCacheSize),
		}

		oversizedToken := strings.Repeat("a", maxTokenLength+1)
		err := plugin.validateToken(t.Context(), oversizedToken)
		if err == nil {
			t.Fatal("Expected error for oversized token, got nil")
		}
		if !strings.Contains(err.Error(), "exceeds maximum length") {
			t.Fatalf("Expected oversized token error message, got: %v", err)
		}
		if mockJWKS.GetCalls() != 0 {
			t.Fatalf("Expected 0 JWKS lookups for oversized token, got %d", mockJWKS.GetCalls())
		}

		plugin.invalidTokenCache.mu.Lock()
		invalidLen := len(plugin.invalidTokenCache.entries)
		plugin.invalidTokenCache.mu.Unlock()
		if invalidLen != 0 {
			t.Fatalf("Expected oversized token not to be cached, got %d entries", invalidLen)
		}
	})

	t.Run("validated token cache enforces max capacity and LRU eviction", func(t *testing.T) {
		const testCapacity = 4

		mockJWKS := newMockJWKSCache()
		mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

		plugin := &VercelAuth{
			config:            config,
			jwks:              mockJWKS,
			tokenCache:        newTokenLRU(testCapacity),
			invalidTokenCache: newTokenLRU(maxInvalidTokenCacheSize),
		}

		now := time.Now()
		tokens := make([]string, testCapacity+1)
		for i := range tokens {
			tok, buildErr := jwt.NewBuilder().
				Issuer(config.Issuer).
				Subject(config.Subject()).
				Audience([]string{config.TokenAudience()}).
				Expiration(now.Add(time.Hour)).
				IssuedAt(now).
				JwtID(fmt.Sprintf("jti-%d", i)).
				Build()
			if buildErr != nil {
				t.Fatalf("Failed to build token %d: %v", i, buildErr)
			}
			hdrs := jws.NewHeaders()
			if setErr := hdrs.Set(jws.KeyIDKey, keyPair.kid); setErr != nil {
				t.Fatalf("Failed to set kid on token %d: %v", i, setErr)
			}
			signed, signErr := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), keyPair.privateKey, jws.WithProtectedHeaders(hdrs)))
			if signErr != nil {
				t.Fatalf("Failed to sign token %d: %v", i, signErr)
			}
			tokens[i] = string(signed)
		}

		for i := range testCapacity {
			if err := plugin.validateToken(t.Context(), tokens[i]); err != nil {
				t.Fatalf("Expected valid token %d to pass validation, got: %v", i, err)
			}
		}

		// Touch tokens[0] so it becomes MRU and tokens[1] becomes LRU
		if err := plugin.validateToken(t.Context(), tokens[0]); err != nil {
			t.Fatalf("Expected cached valid token 0 to pass validation, got: %v", err)
		}

		// Validating one more distinct valid token must evict tokens[1] without growing past capacity
		if err := plugin.validateToken(t.Context(), tokens[testCapacity]); err != nil {
			t.Fatalf("Expected overflow valid token to pass validation, got: %v", err)
		}

		plugin.tokenCache.mu.Lock()
		cacheLen := len(plugin.tokenCache.entries)
		_, hasToken0 := plugin.tokenCache.entries[validatedTokenCacheKey(tokens[0])]
		_, hasToken1 := plugin.tokenCache.entries[validatedTokenCacheKey(tokens[1])]
		_, hasOverflow := plugin.tokenCache.entries[validatedTokenCacheKey(tokens[testCapacity])]
		plugin.tokenCache.mu.Unlock()

		if cacheLen != testCapacity {
			t.Fatalf("Expected validated token cache size %d, got %d", testCapacity, cacheLen)
		}
		if !hasToken0 {
			t.Fatal("Expected recently accessed tokens[0] to remain in validated tokenCache")
		}
		if hasToken1 {
			t.Fatal("Expected least-recently-used tokens[1] to be evicted from validated tokenCache")
		}
		if !hasOverflow {
			t.Fatal("Expected newly validated token to be in validated tokenCache")
		}
	})

	t.Run("rejects whitespace and base64 aliases of a valid token", func(t *testing.T) {
		mockJWKS := newMockJWKSCache()
		mockJWKS.AddKey(keyPair.kid, keyPair.publicKey)

		nextHandler := &mockNextHandler{}
		plugin := &VercelAuth{
			next:              nextHandler,
			name:              "test-plugin",
			log:               slog.New(slog.DiscardHandler),
			config:            &Config{Issuer: config.Issuer, TeamSlug: config.TeamSlug, ProjectName: config.ProjectName, Environment: config.Environment, TokenHeader: "Authorization"},
			jwks:              mockJWKS,
			tokenCache:        newTokenLRU(maxValidatedTokenCacheSize),
			invalidTokenCache: newTokenLRU(maxInvalidTokenCacheSize),
		}

		validToken := newToken(time.Hour)

		// Craft a signature variant that flips unused trailing base64url bits on a 256-byte RSA signature (342 chars, len%4 == 2)
		parts := strings.Split(validToken, ".")
		if len(parts[2])%4 != 2 {
			t.Fatalf("Expected 256-byte RSA signature base64url length %% 4 == 2, got %d", len(parts[2])%4)
		}
		const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		lastIdx := strings.IndexByte(b64urlAlphabet, parts[2][len(parts[2])-1])
		nonCanonicalSig := parts[2][:len(parts[2])-1] + string(b64urlAlphabet[lastIdx^1])
		nonCanonicalBitAlias := parts[0] + "." + parts[1] + "." + nonCanonicalSig

		aliases := []struct {
			name       string
			authHeader string
		}{
			{"extra space after Bearer", "Bearer  " + validToken},
			{"tab after Bearer", "Bearer \t" + validToken},
			{"trailing space", "Bearer " + validToken + " "},
			{"trailing tab", "Bearer " + validToken + "\t"},
			{"trailing newline", "Bearer " + validToken + "\n"},
			{"leading space without Bearer", " " + validToken},
			{"UTF-8 NBSP prefix", "Bearer  " + validToken},
			{"embedded newline in signature", "Bearer " + parts[0] + "." + parts[1] + "." + parts[2][:10] + "\n" + parts[2][10:]},
			{"padded signature", "Bearer " + validToken + "=="},
			{"non-canonical trailing base64 bits", "Bearer " + nonCanonicalBitAlias},
		}

		for _, tc := range aliases {
			nextHandler.called.Store(false)
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req.Header.Set("Authorization", tc.authHeader)
			w := httptest.NewRecorder()

			plugin.ServeHTTP(w, req)

			if w.Code != http.StatusUnauthorized {
				t.Fatalf("%s: expected 401, got %d", tc.name, w.Code)
			}
			if nextHandler.called.Load() {
				t.Fatalf("%s: next handler must not be called", tc.name)
			}
		}

		if mockJWKS.GetCalls() != 0 {
			t.Fatalf("Expected 0 JWKS lookups for malformed/alias tokens, got %d", mockJWKS.GetCalls())
		}

		plugin.tokenCache.mu.Lock()
		validCacheLen := len(plugin.tokenCache.entries)
		plugin.tokenCache.mu.Unlock()
		if validCacheLen != 0 {
			t.Fatalf("Expected 0 entries in validated tokenCache after alias attempts, got %d", validCacheLen)
		}
	})
}

func TestVercelAuth_purgeExpiredValidatedTokens(t *testing.T) {
	now := time.Now()
	plugin := &VercelAuth{
		tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
	}
	plugin.tokenCache.put(validatedTokenCacheKey("expired-a"), now.Add(-2*time.Minute))
	plugin.tokenCache.put(validatedTokenCacheKey("expired-b"), now)
	plugin.tokenCache.put(validatedTokenCacheKey("fresh"), now.Add(2*time.Minute))

	purged := plugin.purgeExpiredValidatedTokens(now)
	if purged != 2 {
		t.Fatalf("Expected to purge 2 entries, got %d", purged)
	}

	plugin.tokenCache.mu.Lock()
	defer plugin.tokenCache.mu.Unlock()

	if len(plugin.tokenCache.entries) != 1 {
		t.Fatalf("Expected 1 entry after purge, got %d", len(plugin.tokenCache.entries))
	}
	_, ok := plugin.tokenCache.entries[validatedTokenCacheKey("fresh")]
	if !ok {
		t.Fatal("Expected fresh entry to remain in cache")
	}
}

func TestVercelAuth_startTokenCachePurger(t *testing.T) {
	now := time.Now()
	plugin := &VercelAuth{
		tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
	}
	plugin.tokenCache.put(validatedTokenCacheKey("expired"), now.Add(-time.Minute))
	plugin.tokenCache.put(validatedTokenCacheKey("fresh"), now.Add(time.Minute))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go plugin.startTokenCachePurger(ctx, 10*time.Millisecond)

	deadline := time.Now().Add(500 * time.Millisecond)
	purged := false
	for time.Now().Before(deadline) {
		plugin.tokenCache.mu.Lock()
		_, expiredExists := plugin.tokenCache.entries[validatedTokenCacheKey("expired")]
		_, freshExists := plugin.tokenCache.entries[validatedTokenCacheKey("fresh")]
		plugin.tokenCache.mu.Unlock()

		if !expiredExists && freshExists {
			purged = true
			break
		}

		time.Sleep(10 * time.Millisecond)
	}

	if !purged {
		t.Fatal("Expected background purger to remove expired entries")
	}
}

func TestVercelAuth_unauthorized(t *testing.T) {
	plugin := &VercelAuth{}

	tests := []struct {
		name    string
		message string
	}{
		{
			name:    "missing token message",
			message: "Missing token",
		},
		{
			name:    "invalid token message",
			message: "Invalid token",
		},
		{
			name:    "custom message",
			message: "Custom error message",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			plugin.unauthorized(w, tt.message)

			if w.Code != http.StatusUnauthorized {
				t.Errorf("Expected status 401, got %d", w.Code)
			}

			contentType := w.Header().Get("Content-Type")
			if contentType != "text/plain; charset=UTF-8" {
				t.Errorf("Expected Content-Type 'text/plain; charset=UTF-8', got %q", contentType)
			}

			body := w.Body.String()
			if body != tt.message {
				t.Errorf("Expected body %q, got %q", tt.message, body)
			}
		})
	}
}

func TestJWTValidation(t *testing.T) {
	config := &Config{
		Issuer:       "https://oidc.vercel.com/test",
		TeamSlug:     "test-team",
		ProjectName:  "test-project",
		Environment:  "test",
		TokenHeader:  "Authorization",
		JWKSEndpoint: "https://oidc.vercel.com/test/.well-known/jwks",
	}

	plugin := &VercelAuth{
		config:     config,
		tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
	}

	tests := []struct {
		name        string
		token       string
		shouldError bool
	}{
		{
			name:        "empty token",
			token:       "",
			shouldError: true,
		},
		{
			name:        "malformed token - not enough parts",
			token:       "invalid.token",
			shouldError: true,
		},
		{
			name:        "malformed token - invalid JSON in header",
			token:       "invalid.header.signature",
			shouldError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := plugin.validateToken(t.Context(), tt.token)
			if tt.shouldError && err == nil {
				t.Errorf("expected error but got none")
			}
			if !tt.shouldError && err != nil {
				t.Errorf("expected no error but got: %v", err)
			}
		})
	}
}

func TestVercelAuth_extractToken(t *testing.T) {
	tests := []struct {
		name          string
		tokenHeader   string
		headers       map[string]string
		expectedToken string
	}{
		{
			name:        "valid token with Bearer prefix",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Authorization": "Bearer testoken123",
			},
			expectedToken: "testoken123",
		},
		{
			name:        "valid token with bearer prefix (lowercase)",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Authorization": "bearer testoken123",
			},
			expectedToken: "testoken123",
		},
		{
			name:        "valid token with mixed case bearer prefix",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Authorization": "BeArEr testoken123",
			},
			expectedToken: "testoken123",
		},
		{
			name:        "valid token without Bearer prefix",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Authorization": "testoken123",
			},
			expectedToken: "testoken123",
		},
		{
			name:        "custom token header",
			tokenHeader: "X-Vercel-Oidc-Token",
			headers: map[string]string{
				"X-Vercel-Oidc-Token": "Bearer testoken123",
			},
			expectedToken: "testoken123",
		},
		{
			name:        "custom token header without Bearer prefix",
			tokenHeader: "X-Custom-Token",
			headers: map[string]string{
				"X-Custom-Token": "testoken123",
			},
			expectedToken: "testoken123",
		},
		{
			name:          "missing token header",
			tokenHeader:   "Authorization",
			headers:       map[string]string{},
			expectedToken: "",
		},
		{
			name:        "empty token header",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Authorization": "",
			},
			expectedToken: "",
		},
		{
			name:        "token with only Bearer prefix (no space)",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Authorization": "Bearer",
			},
			expectedToken: "Bearer",
		},
		{
			name:        "token with Bearer prefix and space but no token",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Authorization": "Bearer ",
			},
			expectedToken: "",
		},
		{
			name:        "token that starts with 'bearer' but is not a prefix",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Authorization": "bearertoken123",
			},
			expectedToken: "bearertoken123",
		},
		{
			name:        "wrong header present",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"X-Custom-Header": "Bearer testoken123",
			},
			expectedToken: "",
		},
		{
			name:        "multiple headers present, correct one with Bearer",
			tokenHeader: "Authorization",
			headers: map[string]string{
				"Content-Type":  "application/json",
				"Authorization": "Bearer testoken123",
				"X-Custom":      "other-value",
			},
			expectedToken: "testoken123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				TokenHeader: tt.tokenHeader,
			}
			v := &VercelAuth{
				config: config,
			}

			headers := http.Header{}
			for key, value := range tt.headers {
				headers.Set(key, value)
			}

			result := v.extractToken(headers)
			if result != tt.expectedToken {
				t.Errorf("extractToken() = %q, want %q", result, tt.expectedToken)
			}
		})
	}
}

func TestVercelAuth_EndToEnd_AsymmetricAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	ec256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate P-256 key: %v", err)
	}
	ec384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate P-384 key: %v", err)
	}
	ec521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate P-521 key: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}
	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA-44 key: %v", err)
	}
	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA-65 key: %v", err)
	}
	mldsa87Key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA-87 key: %v", err)
	}

	jwks := rawJWKS{
		Keys: []rawJWK{
			rsaPublicKeyToRawJWK("kid-rs256", "RS256", &rsaKey.PublicKey),
			rsaPublicKeyToRawJWK("kid-rs384", "RS384", &rsaKey.PublicKey),
			rsaPublicKeyToRawJWK("kid-rs512", "RS512", &rsaKey.PublicKey),
			rsaPublicKeyToRawJWK("kid-ps256", "PS256", &rsaKey.PublicKey),
			rsaPublicKeyToRawJWK("kid-ps384", "PS384", &rsaKey.PublicKey),
			rsaPublicKeyToRawJWK("kid-ps512", "PS512", &rsaKey.PublicKey),
			rsaPublicKeyToRawJWK("kid-rsa-any", "", &rsaKey.PublicKey),
			ecPublicKeyToRawJWK("kid-es256", "ES256", &ec256Key.PublicKey),
			ecPublicKeyToRawJWK("kid-es384", "", &ec384Key.PublicKey),
			ecPublicKeyToRawJWK("kid-es512", "ES512", &ec521Key.PublicKey),
			ed25519PublicKeyToRawJWK("kid-eddsa", "EdDSA", edPub),
			ed25519PublicKeyToRawJWK("kid-ed25519", "Ed25519", edPub),
			ed25519PublicKeyToRawJWK("kid-eddsa-no-alg", "", edPub),
			mldsaPublicKeyToRawJWK("kid-mldsa44", mldsa44Key.PublicKey()),
			mldsaPublicKeyToRawJWK("kid-mldsa65", mldsa65Key.PublicKey()),
			mldsaPublicKeyToRawJWK("kid-mldsa87", mldsa87Key.PublicKey()),
		},
	}

	jwksServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer jwksServer.Close()

	cfg := CreateConfig()
	cfg.Issuer = "https://oidc.vercel.com/test-team"
	cfg.TeamSlug = "test-team"
	cfg.ProjectName = "test-project"
	cfg.Environment = "production"
	cfg.JWKSEndpoint = jwksServer.URL

	nextHandler := &mockNextHandler{}
	handler, err := newWithClient(t.Context(), nextHandler, cfg, "test-vercel-auth", jwksServer.Client())
	if err != nil {
		t.Fatalf("Failed to initialize plugin: %v", err)
	}

	now := time.Now()
	validClaims := testClaims{
		Issuer:    cfg.Issuer,
		Subject:   cfg.Subject(),
		Audience:  []string{cfg.TokenAudience()},
		ExpiresAt: now.Add(time.Hour),
		IssuedAt:  now,
	}

	validCases := []struct {
		name    string
		kid     string
		alg     jwa.SignatureAlgorithm
		signKey any
	}{
		{"RS256", "kid-rs256", jwa.RS256(), rsaKey},
		{"RS384", "kid-rs384", jwa.RS384(), rsaKey},
		{"RS512", "kid-rs512", jwa.RS512(), rsaKey},
		{"PS256", "kid-ps256", jwa.PS256(), rsaKey},
		{"PS384", "kid-ps384", jwa.PS384(), rsaKey},
		{"PS512", "kid-ps512", jwa.PS512(), rsaKey},
		{"RSA without JWK alg using PS256", "kid-rsa-any", jwa.PS256(), rsaKey},
		{"RSA without JWK alg using RS384", "kid-rsa-any", jwa.RS384(), rsaKey},
		{"ES256", "kid-es256", jwa.ES256(), ec256Key},
		{"ES384 without JWK alg", "kid-es384", jwa.ES384(), ec384Key},
		{"ES512", "kid-es512", jwa.ES512(), ec521Key},
		{"EdDSA", "kid-eddsa", jwa.EdDSA(), edPriv},
		{"Ed25519 (RFC 9864)", "kid-ed25519", jwa.EdDSAEd25519(), edPriv},
		{"EdDSA without JWK alg", "kid-eddsa-no-alg", jwa.EdDSA(), edPriv},
		{"ML-DSA-44", "kid-mldsa44", jwa.MLDSA44(), mldsa44Key},
		{"ML-DSA-65", "kid-mldsa65", jwa.MLDSA65(), mldsa65Key},
		{"ML-DSA-87", "kid-mldsa87", jwa.MLDSA87(), mldsa87Key},
	}

	for _, tc := range validCases {
		t.Run("Accepts "+tc.name, func(t *testing.T) {
			nextHandler.called.Store(false)

			tokenString, err := signTestJWT(tc.alg, tc.kid, tc.signKey, validClaims)
			if err != nil {
				t.Fatalf("Failed to sign %s token: %v", tc.name, err)
			}

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.Header.Set("Authorization", "Bearer "+tokenString)
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("Expected status 200 for %s, got %d (%s)", tc.name, w.Code, w.Body.String())
			}
			if !nextHandler.called.Load() {
				t.Fatalf("Expected next handler to be called for %s", tc.name)
			}
		})
	}

	t.Run("Rejects RSA token when JWK alg does not match", func(t *testing.T) {
		nextHandler.called.Store(false)

		// Sign with PS256 against a key constrained to RS256 in JWKS
		tokenString, err := signTestJWT(jwa.PS256(), "kid-rs256", rsaKey, validClaims)
		if err != nil {
			t.Fatalf("Failed to sign token: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.Header.Set("Authorization", "Bearer "+tokenString)
		w := httptest.NewRecorder()

		handler.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("Expected status 401 for mismatched JWK alg, got %d", w.Code)
		}
		if nextHandler.called.Load() {
			t.Fatal("Next handler must not be called for mismatched JWK alg")
		}
	})

	t.Run("Rejects wrong key signature for ECDSA, EdDSA, and ML-DSA", func(t *testing.T) {
		otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("Failed to generate P-256 key: %v", err)
		}
		_, otherEdPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("Failed to generate Ed25519 key: %v", err)
		}
		otherMLDSA44, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatalf("Failed to generate ML-DSA-44 key: %v", err)
		}

		badTokens := []struct {
			name    string
			kid     string
			alg     jwa.SignatureAlgorithm
			signKey any
		}{
			{"ECDSA wrong key", "kid-es256", jwa.ES256(), otherEC},
			{"EdDSA wrong key", "kid-eddsa", jwa.EdDSA(), otherEdPriv},
			{"RSA token using EC kid", "kid-es256", jwa.RS256(), rsaKey},
			{"ML-DSA-44 wrong key", "kid-mldsa44", jwa.MLDSA44(), otherMLDSA44},
			{"ML-DSA-44 token using ML-DSA-65 kid", "kid-mldsa65", jwa.MLDSA44(), mldsa44Key},
			{"ML-DSA-44 token using RS256 kid", "kid-rs256", jwa.MLDSA44(), mldsa44Key},
			{"RS256 token using ML-DSA-44 kid", "kid-mldsa44", jwa.RS256(), rsaKey},
		}

		for _, bt := range badTokens {
			nextHandler.called.Store(false)

			tokenString, err := signTestJWT(bt.alg, bt.kid, bt.signKey, validClaims)
			if err != nil {
				t.Fatalf("Failed to sign token: %v", err)
			}

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.Header.Set("Authorization", "Bearer "+tokenString)
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			if w.Code != http.StatusUnauthorized {
				t.Fatalf("Expected status 401 for %s, got %d", bt.name, w.Code)
			}

			if nextHandler.called.Load() {
				t.Fatalf("Next handler must not be called for %s", bt.name)
			}
		}
	})
}

func TestVercelAuth_validateToken_RejectsDisallowedAlgorithms(t *testing.T) {
	keyPair, err := generateTestKeyPair("test-kid")
	if err != nil {
		t.Fatalf("Failed to generate test key pair: %v", err)
	}

	config := &Config{
		Issuer:      "https://oidc.vercel.com/test-team",
		TeamSlug:    "test-team",
		ProjectName: "test-project",
		Environment: "production",
		TokenHeader: "Authorization",
	}

	now := time.Now()
	claims := testClaims{
		Issuer:    config.Issuer,
		Subject:   config.Subject(),
		Audience:  []string{config.TokenAudience()},
		ExpiresAt: now.Add(time.Hour),
		IssuedAt:  now,
	}

	hmacSecret := keyPair.publicKey.N.Bytes()

	makeUnsignedCustomAlgToken := func(alg string) string {
		headerJSON, _ := json.Marshal(map[string]string{
			"typ": "JWT",
			"alg": alg,
			"kid": keyPair.kid,
		})
		claimsJSON, _ := json.Marshal(map[string]any{
			"iss": claims.Issuer,
			"sub": claims.Subject,
			"aud": claims.Audience,
			"exp": claims.ExpiresAt.Unix(),
			"iat": claims.IssuedAt.Unix(),
		})
		return base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
			base64.RawURLEncoding.EncodeToString(claimsJSON) + "."
	}

	hs256String, err := signTestJWT(jwa.HS256(), keyPair.kid, hmacSecret, claims)
	if err != nil {
		t.Fatalf("Failed to sign HS256 token: %v", err)
	}

	hs384String, err := signTestJWT(jwa.HS384(), keyPair.kid, hmacSecret, claims)
	if err != nil {
		t.Fatalf("Failed to sign HS384 token: %v", err)
	}

	hs512String, err := signTestJWT(jwa.HS512(), keyPair.kid, hmacSecret, claims)
	if err != nil {
		t.Fatalf("Failed to sign HS512 token: %v", err)
	}

	tok, err := buildTestJWT(claims)
	if err != nil {
		t.Fatalf("Failed to build JWT: %v", err)
	}

	noneBytes, err := jwt.Sign(tok, jwt.WithInsecureNoSignature())
	if err != nil {
		t.Fatalf("Failed to create unsecured JWT: %v", err)
	}

	disallowed := []struct {
		name  string
		token string
	}{
		{"HS256", hs256String},
		{"HS384", hs384String},
		{"HS512", hs512String},
		{"none (jwt.WithInsecureNoSignature)", string(noneBytes)},
		{"none (with kid)", makeUnsignedCustomAlgToken("none")},
		{"None (capitalized)", makeUnsignedCustomAlgToken("None")},
		{"NONE (uppercase)", makeUnsignedCustomAlgToken("NONE")},
	}

	for _, tc := range disallowed {
		t.Run("Rejects "+tc.name, func(t *testing.T) {
			localJWKS := newMockJWKSCache()
			localJWKS.AddKey(keyPair.kid, keyPair.publicKey)

			nextHandler := &mockNextHandler{}
			plugin := &VercelAuth{
				next:       nextHandler,
				name:       "test-plugin",
				log:        slog.New(slog.DiscardHandler),
				config:     config,
				jwks:       localJWKS,
				tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
			}

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			w := httptest.NewRecorder()

			plugin.ServeHTTP(w, req)

			if w.Code != http.StatusUnauthorized {
				t.Fatalf("Expected status 401 for %s, got %d", tc.name, w.Code)
			}

			if nextHandler.called.Load() {
				t.Fatalf("Next handler must not be called for %s", tc.name)
			}

			if localJWKS.GetCalls() != 0 {
				t.Fatalf("Expected disallowed %s token to be rejected before JWKS lookup, got %d lookups", tc.name, localJWKS.GetCalls())
			}
		})
	}
}

func TestNew_RedirectRejection(t *testing.T) {
	targetReached := &atomic.Bool{}
	targetServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetReached.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rawJWKS{Keys: []rawJWK{testJWK}})
	}))
	defer targetServer.Close()

	redirectServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer redirectServer.Close()

	origTransport := http.DefaultTransport
	t.Cleanup(func() {
		http.DefaultTransport = origTransport
	})
	http.DefaultTransport = redirectServer.Client().Transport

	cfg := CreateConfig()
	cfg.TeamSlug = "test-team"
	cfg.ProjectName = "test-project"
	cfg.Environment = "production"
	cfg.JWKSEndpoint = redirectServer.URL + "/.well-known/jwks"

	_, err := New(t.Context(), &mockNextHandler{}, cfg, "test-plugin")
	if err == nil {
		t.Fatal("Expected New() to fail when JWKS endpoint returns a redirect")
	}

	if targetReached.Load() {
		t.Fatal("Expected HTTP client not to follow redirect from JWKS endpoint")
	}
}

func TestMLDSA_RFC9964_TestVectors(t *testing.T) {
	// RFC 9964 Appendix A.1 (Figures 3, 4, and 5) uses the 32-byte all-zero seed
	// and payload "It’s a dangerous business, Frodo, going out your door."
	zeroSeed := make([]byte, mldsa.PrivateKeySize)
	const expectedPayloadSegment = "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4"

	vectors := []struct {
		alg       jwa.SignatureAlgorithm
		params    mldsa.Parameters
		kid       string
		pubPrefix string
		pubSuffix string
		headerSeg string
		sigPrefix string
		sigSuffix string
	}{
		{
			alg:       jwa.MLDSA44(),
			params:    mldsa.MLDSA44(),
			kid:       "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o",
			pubPrefix: "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMc",
			pubSuffix: "Dicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ",
			headerSeg: "eyJhbGciOiJNTC1EU0EtNDQiLCJraWQiOiJUNHhsNzBTN01UNlplcTZyOVY5ZlBKR1ZuNzZ3Zm5YSjIxLWd5bzBHdTZvIn0",
			sigPrefix: "knI1Q_9CIzLH5Xy94Kkc7WVKqZcAgtJ3mN",
			sigSuffix: "DzdKWVplcHJ6jKmrsbrEztHd9QAAAAAAAAAAAAAAABIfMEQ",
		},
		{
			alg:       jwa.MLDSA65(),
			params:    mldsa.MLDSA65(),
			kid:       "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM",
			pubPrefix: "QksvJn5Y1bO0TXGs_Gpla7JpUNV8YdsciAvPof6rRD8J",
			pubSuffix: "eUysWWtSGJ9mpxBvsyW1Juo",
			headerSeg: "eyJhbGciOiJNTC1EU0EtNjUiLCJraWQiOiJTdWl1MjlxYmZ1YUJhUjRBdHMtYzZYUUJlUEJfT3BBeEF3Y1RSXzBLWFZNIn0",
			sigPrefix: "zmO9_0bLgJAegoVNymfRo4nGPK5lVtSFGn",
			sigSuffix: "bB0NoUVWBmcY3pGC9TiY6f6Pn-FBUnQkuBhIyPtgAAAAAAAAAABgwVHCUv",
		},
		{
			alg:       jwa.MLDSA87(),
			params:    mldsa.MLDSA87(),
			kid:       "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU",
			pubPrefix: "5F_8jMc9uIXcZi5ioYzY44AylxF_pWWIFKmFtf8dt7Ro",
			pubSuffix: "bVR37kemzQ9K1e3Y0OWhtSj",
			headerSeg: "eyJhbGciOiJNTC1EU0EtODciLCJraWQiOiJ0Um4xSk5Ja2dNc0FCVlFCbFhlREh4QUljY2xoLTJJWDBVZERFelB0NVhVIn0",
			sigPrefix: "hmMrKkUgZwGPQV_WUoXUVq_Z9WOenDZbfM",
			sigSuffix: "fZGS6ez0AAAAAAAAAAALGSAlKzg7Qw",
		},
	}

	for _, vec := range vectors {
		t.Run(vec.alg.String(), func(t *testing.T) {
			sk, err := mldsa.NewPrivateKey(vec.params, zeroSeed)
			if err != nil {
				t.Fatalf("NewPrivateKey(%s) failed: %v", vec.alg, err)
			}

			pubEncoded := base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
			if !strings.HasPrefix(pubEncoded, vec.pubPrefix) || !strings.HasSuffix(pubEncoded, vec.pubSuffix) {
				t.Fatalf("Public key encoding mismatch for %s", vec.alg)
			}

			// Import into jwx AKP JWK and verify RFC 9964 / RFC 7638 thumbprint matches RFC kid.
			pubJWK, err := jwk.Import[jwk.Key](sk.PublicKey())
			if err != nil {
				t.Fatalf("jwk.Import failed: %v", err)
			}

			thumbprint, err := pubJWK.Thumbprint(crypto.SHA256)
			if err != nil {
				t.Fatalf("Thumbprint failed: %v", err)
			}

			gotKid := base64.RawURLEncoding.EncodeToString(thumbprint)
			if gotKid != vec.kid {
				t.Fatalf("RFC 7638 thumbprint = %q, want %q", gotKid, vec.kid)
			}

			// Parse the AKP JWK through parseAndFilterJWKS.
			jwksBytes, err := json.Marshal(rawJWKS{
				Keys: []rawJWK{{
					"kid": vec.kid,
					"kty": "AKP",
					"alg": vec.alg.String(),
					"pub": pubEncoded,
				}},
			})
			if err != nil {
				t.Fatalf("json.Marshal failed: %v", err)
			}

			filteredSet, err := parseAndFilterJWKS(jwksBytes, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatalf("parseAndFilterJWKS failed: %v", err)
			}

			parsedKey, ok := filteredSet.LookupKeyID(vec.kid)
			if !ok {
				t.Fatalf("Expected key %q in filtered set", vec.kid)
			}

			if !keyAllowsAlg(parsedKey, vec.alg) {
				t.Fatalf("Expected keyAllowsAlg(%q) to be true", vec.alg)
			}

			// Compute deterministic JWS signature and verify it matches RFC 9964 Appendix A.1.
			signingInput := vec.headerSeg + "." + expectedPayloadSegment
			rawSig, err := sk.SignDeterministic([]byte(signingInput), nil)
			if err != nil {
				t.Fatalf("SignDeterministic failed: %v", err)
			}

			sigSeg := base64.RawURLEncoding.EncodeToString(rawSig)
			if !strings.HasPrefix(sigSeg, vec.sigPrefix) || !strings.HasSuffix(sigSeg, vec.sigSuffix) {
				t.Fatalf("Deterministic JWS signature mismatch for %s: got %s...%s", vec.alg, sigSeg[:35], sigSeg[len(sigSeg)-30:])
			}

			compactJWS := signingInput + "." + sigSeg
			verifiedPayload, err := jws.Verify([]byte(compactJWS), jws.WithKey(vec.alg, parsedKey))
			if err != nil {
				t.Fatalf("jws.Verify() failed on RFC 9964 vector: %v", err)
			}

			if string(verifiedPayload) != "It’s a dangerous business, Frodo, going out your door." {
				t.Fatalf("Unexpected verified payload: %q", string(verifiedPayload))
			}
		})
	}
}

func TestMLDSA_JWXSignAndVerify(t *testing.T) {
	variants := []struct {
		alg    jwa.SignatureAlgorithm
		params mldsa.Parameters
	}{
		{jwa.MLDSA44(), mldsa.MLDSA44()},
		{jwa.MLDSA65(), mldsa.MLDSA65()},
		{jwa.MLDSA87(), mldsa.MLDSA87()},
	}

	keys := make(map[jwa.SignatureAlgorithm]*mldsa.PrivateKey, len(variants))
	for _, v := range variants {
		sk, err := mldsa.GenerateKey(v.params)
		if err != nil {
			t.Fatalf("GenerateKey(%s) failed: %v", v.params, err)
		}

		keys[v.alg] = sk
	}

	for _, tc := range variants {
		t.Run(tc.alg.String(), func(t *testing.T) {
			sk := keys[tc.alg]
			pk := sk.PublicKey()

			now := time.Now()
			tok, err := jwt.NewBuilder().
				Issuer("https://oidc.vercel.com/test-team").
				Subject("owner:test-team:project:test-project:environment:production").
				Audience([]string{"https://vercel.com/test-team"}).
				Expiration(now.Add(time.Hour)).
				IssuedAt(now).
				Build()
			if err != nil {
				t.Fatalf("jwt.NewBuilder failed: %v", err)
			}

			hdrs := jws.NewHeaders()
			err = hdrs.Set(jws.KeyIDKey, "kid-"+tc.alg.String())
			if err != nil {
				t.Fatalf("hdrs.Set failed: %v", err)
			}

			signed, err := jwt.Sign(tok, jwt.WithKey(tc.alg, sk, jws.WithProtectedHeaders(hdrs)))
			if err != nil {
				t.Fatalf("jwt.Sign failed: %v", err)
			}

			_, err = jwt.Parse(signed, jwt.WithKey(tc.alg, pk))
			if err != nil {
				t.Fatalf("jwt.Parse failed for valid %s token: %v", tc.alg, err)
			}

			// Tampering with signature must fail verification.
			parts := strings.Split(string(signed), ".")
			sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatalf("DecodeString failed: %v", err)
			}

			sigBytes[0] ^= 0xff
			tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sigBytes)
			_, err = jwt.Parse([]byte(tampered), jwt.WithKey(tc.alg, pk))
			if err == nil {
				t.Fatal("Expected tampered signature to fail verification")
			}

			// Signature created with non-empty FIPS 204 context must be rejected (RFC 9964 Section 3.1).
			signingInput := parts[0] + "." + parts[1]
			ctxSig, err := sk.Sign(rand.Reader, []byte(signingInput), &mldsa.Options{Context: "non-empty"})
			if err != nil {
				t.Fatalf("Sign with context failed: %v", err)
			}

			ctxJWS := signingInput + "." + base64.RawURLEncoding.EncodeToString(ctxSig)
			_, err = jwt.Parse([]byte(ctxJWS), jwt.WithKey(tc.alg, pk))
			if err == nil {
				t.Fatal("Expected signature with non-empty context to fail verification")
			}

			// Cross-parameter-set keys must be rejected for both Sign and Parse.
			for _, other := range variants {
				if other.alg == tc.alg {
					continue
				}

				otherSK := keys[other.alg]

				_, err = jwt.Sign(tok, jwt.WithKey(tc.alg, otherSK))
				if err == nil {
					t.Fatalf("Expected error signing %s with %s key", tc.alg, other.alg)
				}

				_, err = jwt.Parse(signed, jwt.WithKey(tc.alg, otherSK.PublicKey()))
				if err == nil {
					t.Fatalf("Expected error verifying %s with %s key", tc.alg, other.alg)
				}
			}
		})
	}
}

func TestKeyAllowsAlg_EdgeCases(t *testing.T) {
	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	pubJWK, err := jwk.Import[jwk.Key](mldsa44Key.PublicKey())
	if err != nil {
		t.Fatalf("jwk.Import public key failed: %v", err)
	}

	privJWK, err := jwk.Import[jwk.Key](mldsa44Key)
	if err != nil {
		t.Fatalf("jwk.Import private key failed: %v", err)
	}

	pubNoAlg, err := pubJWK.Clone()
	if err != nil {
		t.Fatalf("Clone failed: %v", err)
	}

	_ = pubNoAlg.Remove(jwk.AlgorithmKey)

	cases := []struct {
		name string
		key  jwk.Key
		alg  jwa.SignatureAlgorithm
		want bool
	}{
		{
			name: "ML-DSA-44 public key allows ML-DSA-44",
			key:  pubJWK,
			alg:  jwa.MLDSA44(),
			want: true,
		},
		{
			name: "ML-DSA-44 public key rejects ML-DSA-65",
			key:  pubJWK,
			alg:  jwa.MLDSA65(),
			want: false,
		},
		{
			name: "AKP public key without alg is rejected",
			key:  pubNoAlg,
			alg:  jwa.MLDSA44(),
			want: false,
		},
		{
			name: "AKP private key is rejected for verification",
			key:  privJWK,
			alg:  jwa.MLDSA44(),
			want: false,
		},
		{
			name: "nil key returns false",
			key:  nil,
			alg:  jwa.MLDSA44(),
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := keyAllowsAlg(tc.key, tc.alg)
			if got != tc.want {
				t.Fatalf("keyAllowsAlg(%q) = %v, want %v", tc.alg, got, tc.want)
			}
		})
	}
}

func TestVercelAuth_MLDSA_Middleware(t *testing.T) {
	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("GenerateKey(MLDSA44) failed: %v", err)
	}
	otherMLDSA44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("GenerateKey(MLDSA44) failed: %v", err)
	}
	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("GenerateKey(MLDSA65) failed: %v", err)
	}
	mldsa87Key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey(MLDSA87) failed: %v", err)
	}

	jwks := rawJWKS{
		Keys: []rawJWK{
			mldsaPublicKeyToRawJWK("kid-mldsa44", mldsa44Key.PublicKey()),
			mldsaPublicKeyToRawJWK("kid-mldsa65", mldsa65Key.PublicKey()),
			mldsaPublicKeyToRawJWK("kid-mldsa87", mldsa87Key.PublicKey()),
		},
	}

	jwksServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/test-team/.well-known/jwks" {
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer jwksServer.Close()

	origTransport := http.DefaultTransport
	t.Cleanup(func() {
		http.DefaultTransport = origTransport
	})
	http.DefaultTransport = jwksServer.Client().Transport

	const (
		teamSlug    = "test-team"
		projectName = "test-project"
		environment = "production"
		audience    = "traefik-vercel-auth:mldsa-test"
	)
	issuer := jwksServer.URL + "/" + teamSlug

	cfg := CreateConfig()
	cfg.Issuer = issuer
	cfg.TeamSlug = teamSlug
	cfg.ProjectName = projectName
	cfg.Environment = environment
	cfg.Audience = audience

	nextHandler := &mockNextHandler{}
	handler, err := New(t.Context(), nextHandler, cfg, "test-vercel-auth")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	now := time.Now()
	validSubject := cfg.Subject()
	signToken := func(alg jwa.SignatureAlgorithm, kid string, key any, extraData string, aud string) string {
		t.Helper()
		b := jwt.NewBuilder().
			Issuer(issuer).
			Subject(validSubject).
			Audience([]string{aud}).
			Expiration(now.Add(time.Hour)).
			IssuedAt(now)
		if extraData != "" {
			b = b.Claim("custom_data", extraData)
		}
		tok, err := b.Build()
		if err != nil {
			t.Fatalf("jwt.NewBuilder.Build() failed: %v", err)
		}

		hdrs := jws.NewHeaders()
		err = hdrs.Set(jws.KeyIDKey, kid)
		if err != nil {
			t.Fatalf("hdrs.Set(kid) failed: %v", err)
		}

		signed, err := jwt.Sign(tok, jwt.WithKey(alg, key, jws.WithProtectedHeaders(hdrs)))
		if err != nil {
			t.Fatalf("jwt.Sign(%s) failed: %v", alg, err)
		}

		return string(signed)
	}

	mldsa65Valid := signToken(jwa.MLDSA65(), "kid-mldsa65", mldsa65Key, "", audience)
	parts := strings.Split(mldsa65Valid, ".")
	tamperedMLDSA65 := parts[0] + "." + parts[1] + ".A" + parts[2][1:]
	if parts[2][0] == 'A' {
		tamperedMLDSA65 = parts[0] + "." + parts[1] + ".B" + parts[2][1:]
	}

	// Build a claim set with ~2.5 KB of extra metadata so total JWT length exceeds 8192 bytes
	// (since ML-DSA-87 signature alone is ~6170 base64url chars) while staying under maxTokenLength.
	largeMLDSA87 := signToken(jwa.MLDSA87(), "kid-mldsa87", mldsa87Key, strings.Repeat("x", 2500), audience)
	if len(largeMLDSA87) <= 8192 || len(largeMLDSA87) > maxTokenLength {
		t.Fatalf("Expected token length in (8192, %d], got %d", maxTokenLength, len(largeMLDSA87))
	}

	cases := []struct {
		name       string
		token      string
		wantStatus int
	}{
		{
			name:       "accepts ML-DSA-44 token",
			token:      signToken(jwa.MLDSA44(), "kid-mldsa44", mldsa44Key, "", audience),
			wantStatus: http.StatusOK,
		},
		{
			name:       "accepts ML-DSA-65 token",
			token:      mldsa65Valid,
			wantStatus: http.StatusOK,
		},
		{
			name:       "accepts large ML-DSA-87 token (>8 KiB)",
			token:      largeMLDSA87,
			wantStatus: http.StatusOK,
		},
		{
			name:       "rejects tampered ML-DSA-65 signature",
			token:      tamperedMLDSA65,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "rejects ML-DSA-44 signed with wrong key",
			token:      signToken(jwa.MLDSA44(), "kid-mldsa44", otherMLDSA44Key, "", audience),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "rejects ML-DSA-44 token referencing ML-DSA-65 kid",
			token:      signToken(jwa.MLDSA44(), "kid-mldsa65", mldsa44Key, "", audience),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "rejects ML-DSA-44 token with wrong audience",
			token:      signToken(jwa.MLDSA44(), "kid-mldsa44", mldsa44Key, "", "wrong-audience"),
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nextHandler.called.Store(false)

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			if w.Code != tc.wantStatus {
				t.Fatalf("got HTTP %d (%q), want HTTP %d", w.Code, w.Body.String(), tc.wantStatus)
			}

			if (tc.wantStatus == http.StatusOK) != nextHandler.called.Load() {
				t.Fatalf("nextHandler.called = %v, want %v", nextHandler.called.Load(), tc.wantStatus == http.StatusOK)
			}
		})
	}

	// Reject unregistered pre-hash ML-DSA algorithm names before JWKS lookup.
	localJWKS := newMockJWKSCache()
	localJWKS.AddKeyWithAlg("kid-mldsa87", mldsa87Key.PublicKey(), jwa.MLDSA87().String())
	plugin2 := &VercelAuth{
		config:     cfg,
		jwks:       localJWKS,
		tokenCache: newTokenLRU(maxValidatedTokenCacheSize),
	}
	headerJSON, _ := json.Marshal(map[string]string{
		"typ": "JWT",
		"alg": "HashML-DSA-87-with-SHA512",
		"kid": "kid-mldsa87",
	})
	claimsJSON, _ := json.Marshal(map[string]any{
		"iss": issuer,
		"sub": validSubject,
		"aud": audience,
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
	})
	unregisteredToken := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON) + ".c2ln"

	err = plugin2.validateToken(t.Context(), unregisteredToken)
	if err == nil {
		t.Fatal("Expected unregistered HashML-DSA algorithm to be rejected")
	}

	if localJWKS.GetCalls() != 0 {
		t.Fatalf("Expected 0 JWKS lookups for unregistered algorithm, got %d", localJWKS.GetCalls())
	}
}
