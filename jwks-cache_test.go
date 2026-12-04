package traefik_oidc_auth_plugin

import (
	"context"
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
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

type rawJWK map[string]any

type rawJWKS struct {
	Keys []rawJWK `json:"keys"`
}

var (
	testRSAKey *rsa.PrivateKey
	testJWK    rawJWK
)

func init() {
	var err error
	testRSAKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("Failed to generate test RSA key: %v", err))
	}

	testJWK = rsaPublicKeyToRawJWK("test-kid", "RS256", &testRSAKey.PublicKey)
}

func rsaPublicKeyToRawJWK(kid string, alg string, pub *rsa.PublicKey) rawJWK {
	m := rawJWK{
		"kid": kid,
		"kty": "RSA",
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
	if alg != "" {
		m["alg"] = alg
	}
	return m
}

func ecPublicKeyToRawJWK(kid string, alg string, pub *ecdsa.PublicKey) rawJWK {
	var (
		crv       string
		coordSize int
	)
	switch pub.Curve {
	case elliptic.P256():
		crv = "P-256"
		coordSize = 32
	case elliptic.P384():
		crv = "P-384"
		coordSize = 48
	case elliptic.P521():
		crv = "P-521"
		coordSize = 66
	default:
		panic("unsupported curve")
	}

	raw, err := pub.Bytes()
	if err != nil {
		panic(fmt.Sprintf("failed to encode ECDSA public key: %v", err))
	}

	xBytes := raw[1 : 1+coordSize]
	yBytes := raw[1+coordSize : 1+2*coordSize]

	m := rawJWK{
		"kid": kid,
		"kty": "EC",
		"use": "sig",
		"crv": crv,
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
	}
	if alg != "" {
		m["alg"] = alg
	}
	return m
}

func ed25519PublicKeyToRawJWK(kid string, alg string, pub ed25519.PublicKey) rawJWK {
	m := rawJWK{
		"kid": kid,
		"kty": "OKP",
		"use": "sig",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(pub),
	}
	if alg != "" {
		m["alg"] = alg
	}
	return m
}

func mldsaPublicKeyToRawJWK(kid string, pub *mldsa.PublicKey) rawJWK {
	return rawJWK{
		"kid": kid,
		"kty": "AKP",
		"use": "sig",
		"alg": pub.Parameters().String(),
		"pub": base64.RawURLEncoding.EncodeToString(pub.Bytes()),
	}
}

func cloneRawJWK(src rawJWK) rawJWK {
	dst := make(rawJWK, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func newTestJWKSCache(t *testing.T, client *http.Client, endpoint string) *jwksCache {
	t.Helper()
	cache, err := newJWKSCache(t.Context(), client, slog.New(slog.DiscardHandler), endpoint)
	if err != nil {
		t.Fatalf("newJWKSCache failed: %v", err)
	}

	t.Cleanup(func() {
		_ = cache.Close()
	})

	return cache
}

func TestJWKSCache_GetKey_CacheHit(t *testing.T) {
	jwks := rawJWKS{
		Keys: []rawJWK{testJWK},
	}

	calls := &atomic.Int32{}
	var seenUserAgent atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		seenUserAgent.Store(r.Header.Get("User-Agent"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	// First call should trigger a refresh
	k1, err := cache.GetKey(t.Context(), "test-kid")
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}

	if k1 == nil {
		t.Fatal("Expected public key, got nil")
	}
	if calls.Load() != 1 {
		t.Fatalf("Expected server to be called once, got %d calls", calls.Load())
	}

	gotUA, _ := seenUserAgent.Load().(string)
	if gotUA != userAgent {
		t.Fatalf("Expected User-Agent %q, got %q", userAgent, gotUA)
	}

	// Second call should use httprc cached set (no HTTP request)
	k2, err := cache.GetKey(t.Context(), "test-kid")
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}
	if k2 == nil {
		t.Fatal("Expected public key, got nil")
	}
	if calls.Load() != 1 {
		t.Fatalf("Expected server to be called once, got %d calls", calls.Load())
	}

	pk1, err := jwk.Export[*rsa.PublicKey](k1)
	if err != nil {
		t.Fatalf("Failed to export first RSA key: %v", err)
	}
	pk2, err := jwk.Export[*rsa.PublicKey](k2)
	if err != nil {
		t.Fatalf("Failed to export second RSA key: %v", err)
	}
	if pk1.N.Cmp(pk2.N) != 0 || pk1.E != pk2.E {
		t.Error("Expected same public key from cache")
	}
}

func TestJWKSCache_GetKey_KeyNotFound(t *testing.T) {
	differentJWK := cloneRawJWK(testJWK)
	differentJWK["kid"] = "different-kid"
	jwks := rawJWKS{
		Keys: []rawJWK{differentJWK},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	pk, err := cache.GetKey(t.Context(), "test-kid")
	if err == nil {
		t.Fatal("Expected error for key not found")
	}
	if pk != nil {
		t.Error("Expected nil public key")
	}
}

func TestJWKSCache_GetKey_EmptyKid(t *testing.T) {
	cache := newTestJWKSCache(t, &http.Client{}, "https://example.com/.well-known/jwks")

	_, err := cache.GetKey(t.Context(), "")
	if err == nil {
		t.Fatal("Expected error for empty kid")
	}
}

func TestJWKSCache_GetKey_ContextCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rawJWKS{Keys: []rawJWK{}})
	}))
	defer server.Close()

	cacheCtx, cancelCache := context.WithCancel(t.Context())
	defer cancelCache()
	cache, err := newJWKSCache(cacheCtx, server.Client(), slog.New(slog.DiscardHandler), server.URL)
	if err != nil {
		t.Fatalf("newJWKSCache failed: %v", err)
	}
	defer func() {
		cancelCache()
		_ = cache.Close()
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	_, err = cache.GetKey(ctx, "test-kid")
	if err == nil {
		t.Fatal("Expected error due to context cancellation")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Unexpected error: %v", err)
	}
}

func TestJWKSCache_SingleInFlightRefresh(t *testing.T) {
	jwks := rawJWKS{
		Keys: []rawJWK{testJWK},
	}

	requestCount := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	const numGoroutines = 10
	var wg sync.WaitGroup
	results := make([]jwk.Key, numGoroutines)
	errs := make([]error, numGoroutines)

	for i := range numGoroutines {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			pk, err := cache.GetKey(t.Context(), "test-kid")
			results[index] = pk
			errs[index] = err
		}(i)
	}

	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("Goroutine %d got error: %v", i, err)
		}
	}

	var firstRSA *rsa.PublicKey
	for i, k := range results {
		if k == nil {
			t.Errorf("Goroutine %d got nil key", i)
			continue
		}
		pk, err := jwk.Export[*rsa.PublicKey](k)
		if err != nil {
			t.Errorf("Goroutine %d failed to export RSA key: %v", i, err)
			continue
		}
		if firstRSA == nil {
			firstRSA = pk
		} else if pk.N.Cmp(firstRSA.N) != 0 || pk.E != firstRSA.E {
			t.Errorf("Goroutine %d got different key", i)
		}
	}

	if requestCount.Load() != 1 {
		t.Errorf("Expected exactly 1 HTTP request, got: %d", requestCount.Load())
	}
}

func TestJWKSCache_RefreshTooSoon(t *testing.T) {
	jwks := rawJWKS{
		Keys: []rawJWK{testJWK},
	}

	requestCount := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	// First request triggers refresh
	k1, err := cache.GetKey(t.Context(), "test-kid")
	if err != nil || k1 == nil {
		t.Fatalf("First request failed: key=%v, err=%v", k1, err)
	}

	// Requesting a missing kid immediately after should hit ErrRefreshTooSoon cooldown
	k2, err := cache.GetKey(t.Context(), "missing-kid")
	if err == nil {
		t.Fatal("Expected error due to refresh too soon")
	}
	if !errors.Is(err, ErrRefreshTooSoon) {
		t.Fatalf("Expected ErrRefreshTooSoon, got: %v", err)
	}
	if k2 != nil {
		t.Error("Expected nil key")
	}

	if requestCount.Load() != 1 {
		t.Errorf("Expected exactly 1 HTTP request, got: %d", requestCount.Load())
	}
}

func TestJWKSCache_ConcurrentRefreshWithCancellation(t *testing.T) {
	jwks := rawJWKS{
		Keys: []rawJWK{testJWK},
	}

	requestCount := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	const numGoroutines = 5
	var wg sync.WaitGroup
	results := make([]jwk.Key, numGoroutines)
	errs := make([]error, numGoroutines)

	for i := range numGoroutines {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()

			ctx := t.Context()
			if index < 2 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
			}

			pk, err := cache.GetKey(ctx, "test-kid")
			results[index] = pk
			errs[index] = err
		}(i)
	}

	wg.Wait()

	for i := range 2 {
		if errs[i] == nil {
			t.Errorf("Goroutine %d should have an error due to context cancellation", i)
		}
		if results[i] != nil {
			t.Errorf("Goroutine %d should have nil result", i)
		}
	}

	for i := 2; i < numGoroutines; i++ {
		if errs[i] != nil {
			t.Errorf("Goroutine %d should succeed, got error: %v", i, errs[i])
		}
		if results[i] == nil {
			t.Errorf("Goroutine %d should have non-nil result", i)
		}
	}

	if requestCount.Load() != 1 {
		t.Errorf("Expected exactly 1 HTTP request, got: %d", requestCount.Load())
	}
}

func TestJWKSCache_BackgroundRefresh(t *testing.T) {
	rotatedKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate rotated RSA key: %v", err)
	}
	rotatedJWK := rsaPublicKeyToRawJWK("rotated-kid", "RS256", &rotatedKey.PublicKey)

	var serveRotated atomic.Bool
	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=1")
		if serveRotated.Load() {
			_ = json.NewEncoder(w).Encode(rawJWKS{Keys: []rawJWK{testJWK, rotatedJWK}})
			return
		}
		_ = json.NewEncoder(w).Encode(rawJWKS{Keys: []rawJWK{testJWK}})
	}))
	defer server.Close()

	cache, err := newJWKSCacheWithMinInterval(t.Context(), server.Client(), slog.New(slog.DiscardHandler), server.URL, time.Second)
	if err != nil {
		t.Fatalf("newJWKSCacheWithMinInterval failed: %v", err)
	}
	t.Cleanup(func() {
		_ = cache.Close()
	})

	err = cache.Refresh(t.Context())
	if err != nil {
		t.Fatalf("Initial Refresh failed: %v", err)
	}

	// Switch upstream JWKS to include rotated-kid and wait for httprc's background worker to sync it
	serveRotated.Store(true)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		set := cache.resource.Resource()
		if set != nil {
			_, ok := set.LookupKeyID("rotated-kid")
			if ok {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	t.Fatalf("Expected httprc background refresh to load rotated-kid (fetches=%d)", fetches.Load())
}

func TestJWKSCache_HTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	_, err := cache.GetKey(t.Context(), "test-kid")
	if err == nil {
		t.Fatal("Expected error for HTTP 500")
	}
}

func TestJWKSCache_InvalidJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, "invalid json")
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	_, err := cache.GetKey(t.Context(), "test-kid")
	if err == nil {
		t.Fatal("Expected error for invalid JSON")
	}
}

func TestJWKSCache_OversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[`))
		padding := make([]byte, maxJWKSResponseBytes)
		for i := range padding {
			padding[i] = ' '
		}
		_, _ = w.Write(padding)
		_, _ = w.Write([]byte(`]}`))
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	_, err := cache.GetKey(t.Context(), "test-kid")
	if err == nil {
		t.Fatal("Expected error for oversized JWKS response, got nil")
	}
}

func TestJWKSCache_EmptyKeySetPreservesExistingCache(t *testing.T) {
	returnEmpty := &atomic.Bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if returnEmpty.Load() {
			_ = json.NewEncoder(w).Encode(rawJWKS{Keys: []rawJWK{}})
			return
		}
		_ = json.NewEncoder(w).Encode(rawJWKS{Keys: []rawJWK{testJWK}})
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	k, err := cache.GetKey(t.Context(), "test-kid")
	if err != nil || k == nil {
		t.Fatalf("Expected initial key fetch to succeed, got key=%v, err=%v", k, err)
	}

	// Expire refresh cooldown and make upstream return an empty key set
	cache.refreshMu.Lock()
	cache.lastRefresh = time.Now().Add(-2 * minRefreshInterval)
	cache.refreshMu.Unlock()
	returnEmpty.Store(true)

	err = cache.Refresh(t.Context())
	if err == nil {
		t.Fatal("Expected Refresh() to fail when JWKS returns no valid keys")
	}

	// Previously cached key must still be intact in httprc's resource
	kAfter, err := cache.GetKey(t.Context(), "test-kid")
	if err != nil || kAfter == nil {
		t.Fatalf("Expected existing cached key to be preserved, got key=%v, err=%v", kAfter, err)
	}
}

func TestJWKSCache_AsymmetricAndSkippedKeys(t *testing.T) {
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
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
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

	rsaPS256 := cloneRawJWK(testJWK)
	rsaPS256["kid"] = "rsa-ps256"
	rsaPS256["alg"] = "PS256"

	rsaNoAlgNoUse := cloneRawJWK(testJWK)
	rsaNoAlgNoUse["kid"] = "rsa-no-alg-no-use"
	delete(rsaNoAlgNoUse, "alg")
	delete(rsaNoAlgNoUse, "use")

	ec256JWK := ecPublicKeyToRawJWK("ec-p256", "ES256", &ec256Key.PublicKey)
	ec384NoAlgJWK := ecPublicKeyToRawJWK("ec-p384-no-alg", "", &ec384Key.PublicKey)
	ec521JWK := ecPublicKeyToRawJWK("ec-p521", "ES512", &ec521Key.PublicKey)
	edJWK := ed25519PublicKeyToRawJWK("ed25519", "EdDSA", edPub)
	edRFC9864JWK := ed25519PublicKeyToRawJWK("ed25519-rfc9864", "Ed25519", edPub)
	edNoAlgJWK := ed25519PublicKeyToRawJWK("ed25519-no-alg", "", edPub)
	mldsa44JWK := mldsaPublicKeyToRawJWK("mldsa-44", mldsa44Key.PublicKey())
	mldsa65JWK := mldsaPublicKeyToRawJWK("mldsa-65", mldsa65Key.PublicKey())
	delete(mldsa65JWK, "use")
	mldsa87JWK := mldsaPublicKeyToRawJWK("mldsa-87", mldsa87Key.PublicKey())

	// Invalid / disallowed keys that must be skipped without breaking valid keys
	octHS256 := rawJWK{
		"kid": "sym-hs256",
		"kty": "oct",
		"use": "sig",
		"alg": "HS256",
		"k":   base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	}
	rsaHS256 := cloneRawJWK(testJWK)
	rsaHS256["kid"] = "rsa-hs256"
	rsaHS256["alg"] = "HS256"

	rsaNone := cloneRawJWK(testJWK)
	rsaNone["kid"] = "rsa-none"
	rsaNone["alg"] = "none"

	encKey := ecPublicKeyToRawJWK("ec-enc", "ES256", &ec256Key.PublicKey)
	encKey["use"] = "enc"

	ecWrongAlg := ecPublicKeyToRawJWK("ec-wrong-alg", "ES384", &ec256Key.PublicKey)

	ecOffCurve := ecPublicKeyToRawJWK("ec-off-curve", "ES256", &ec256Key.PublicKey)
	zeroCoord := make([]byte, 32)
	ecOffCurve["x"] = base64.RawURLEncoding.EncodeToString(zeroCoord)
	ecOffCurve["y"] = base64.RawURLEncoding.EncodeToString(zeroCoord)

	akpNoAlg := mldsaPublicKeyToRawJWK("akp-no-alg", mldsa44Key.PublicKey())
	delete(akpNoAlg, "alg")

	akpWithPriv := mldsaPublicKeyToRawJWK("akp-with-priv", mldsa44Key.PublicKey())
	akpWithPriv["priv"] = base64.RawURLEncoding.EncodeToString(mldsa44Key.Bytes())

	akpWrongAlg := mldsaPublicKeyToRawJWK("akp-wrong-alg", mldsa44Key.PublicKey())
	akpWrongAlg["alg"] = jwa.MLDSA65().String()

	jwks := rawJWKS{
		Keys: []rawJWK{
			testJWK,
			rsaPS256,
			rsaNoAlgNoUse,
			ec256JWK,
			ec384NoAlgJWK,
			ec521JWK,
			edJWK,
			edRFC9864JWK,
			edNoAlgJWK,
			mldsa44JWK,
			mldsa65JWK,
			mldsa87JWK,
			octHS256,
			rsaHS256,
			rsaNone,
			encKey,
			ecWrongAlg,
			ecOffCurve,
			akpNoAlg,
			akpWithPriv,
			akpWrongAlg,
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := newTestJWKSCache(t, server.Client(), server.URL)

	validKids := []string{
		"test-kid",
		"rsa-ps256",
		"rsa-no-alg-no-use",
		"ec-p256",
		"ec-p384-no-alg",
		"ec-p521",
		"ed25519",
		"ed25519-rfc9864",
		"ed25519-no-alg",
		"mldsa-44",
		"mldsa-65",
		"mldsa-87",
	}
	for _, kid := range validKids {
		k, err := cache.GetKey(t.Context(), kid)
		if err != nil {
			t.Errorf("Expected key %q to be cached, got error: %v", kid, err)
			continue
		}
		if k == nil {
			t.Errorf("Expected non-nil key for %q", kid)
		}
	}

	skippedKids := []string{
		"sym-hs256",
		"rsa-hs256",
		"rsa-none",
		"ec-enc",
		"ec-wrong-alg",
		"ec-off-curve",
		"akp-no-alg",
		"akp-with-priv",
		"akp-wrong-alg",
	}
	cachedSet := cache.resource.Resource()
	for _, kid := range skippedKids {
		_, exists := cachedSet.LookupKeyID(kid)
		if exists {
			t.Errorf("Expected invalid/disallowed key %q to be skipped, but it was cached", kid)
		}
	}
}

func TestParseAndFilterJWKS_ValidationErrors(t *testing.T) {
	ec256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate P-256 key: %v", err)
	}

	validEC := ecPublicKeyToRawJWK("ec", "ES256", &ec256Key.PublicKey)

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}
	validOKP := ed25519PublicKeyToRawJWK("okp", "EdDSA", edPub)

	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA-44 key: %v", err)
	}
	validAKP := mldsaPublicKeyToRawJWK("akp", mldsa44Key.PublicKey())

	smallOrderEd25519 := make([]byte, ed25519.PublicKeySize)
	smallOrderEd25519[0] = 1 // Ed25519 identity point

	tests := []struct {
		name string
		jwk  rawJWK
	}{
		{
			name: "unsupported kty oct",
			jwk:  rawJWK{"kid": "k1", "kty": "oct", "alg": "HS256", "k": base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		},
		{
			name: "none algorithm",
			jwk:  rawJWK{"kid": "k1", "kty": "RSA", "alg": "none", "n": testJWK["n"], "e": testJWK["e"]},
		},
		{
			name: "HS384 algorithm",
			jwk:  rawJWK{"kid": "k1", "kty": "RSA", "alg": "HS384", "n": testJWK["n"], "e": testJWK["e"]},
		},
		{
			name: "RSA key with EC algorithm",
			jwk:  rawJWK{"kid": "k1", "kty": "RSA", "alg": "ES256", "n": testJWK["n"], "e": testJWK["e"]},
		},
		{
			name: "RSA missing modulus",
			jwk:  rawJWK{"kid": "k1", "kty": "RSA", "alg": "RS256", "e": testJWK["e"]},
		},
		{
			name: "RSA exponent too small",
			jwk:  rawJWK{"kid": "k1", "kty": "RSA", "alg": "RS256", "n": testJWK["n"], "e": base64.RawURLEncoding.EncodeToString([]byte{1})},
		},
		{
			name: "EC unsupported curve",
			jwk:  rawJWK{"kid": "k1", "kty": "EC", "crv": "P-224", "x": validEC["x"], "y": validEC["y"]},
		},
		{
			name: "EC truncated x coordinate",
			jwk:  rawJWK{"kid": "k1", "kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 31)), "y": validEC["y"]},
		},
		{
			name: "EC point not on curve",
			jwk: func() rawJWK {
				j := cloneRawJWK(validEC)
				xBytes := make([]byte, 32)
				xBytes[31] = 1
				yBytes := make([]byte, 32)
				yBytes[31] = 1
				j["x"] = base64.RawURLEncoding.EncodeToString(xBytes)
				j["y"] = base64.RawURLEncoding.EncodeToString(yBytes)
				return j
			}(),
		},
		{
			name: "OKP unsupported curve X25519",
			jwk:  rawJWK{"kid": "k1", "kty": "OKP", "crv": "X25519", "x": validOKP["x"]},
		},
		{
			name: "OKP unexpected y coordinate",
			jwk:  rawJWK{"kid": "k1", "kty": "OKP", "crv": "Ed25519", "x": validOKP["x"], "y": validOKP["x"]},
		},
		{
			name: "OKP wrong key length",
			jwk:  rawJWK{"kid": "k1", "kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 16))},
		},
		{
			name: "OKP small-order Ed25519 identity key rejected",
			jwk:  rawJWK{"kid": "k1", "kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(smallOrderEd25519)},
		},
		{
			name: "OKP mismatched alg",
			jwk:  rawJWK{"kid": "k1", "kty": "OKP", "crv": "Ed25519", "alg": "ES256", "x": validOKP["x"]},
		},
		{
			name: "AKP missing required alg",
			jwk:  rawJWK{"kid": "k1", "kty": "AKP", "pub": validAKP["pub"]},
		},
		{
			name: "AKP missing required pub",
			jwk:  rawJWK{"kid": "k1", "kty": "AKP", "alg": jwa.MLDSA44().String()},
		},
		{
			name: "AKP forbidden priv parameter in public key",
			jwk:  rawJWK{"kid": "k1", "kty": "AKP", "alg": jwa.MLDSA44().String(), "pub": validAKP["pub"], "priv": base64.RawURLEncoding.EncodeToString(mldsa44Key.Bytes())},
		},
		{
			name: "AKP incompatible allowed alg EdDSA",
			jwk:  rawJWK{"kid": "k1", "kty": "AKP", "alg": jwa.EdDSA().String(), "pub": validAKP["pub"]},
		},
		{
			name: "AKP unsupported ML-DSA variant",
			jwk:  rawJWK{"kid": "k1", "kty": "AKP", "alg": "ML-DSA-1024", "pub": validAKP["pub"]},
		},
		{
			name: "AKP invalid base64 pub",
			jwk:  rawJWK{"kid": "k1", "kty": "AKP", "alg": jwa.MLDSA44().String(), "pub": "not!valid!base64"},
		},
		{
			name: "AKP wrong pub byte length for alg",
			jwk:  rawJWK{"kid": "k1", "kty": "AKP", "alg": jwa.MLDSA65().String(), "pub": validAKP["pub"]},
		},
		{
			name: "AKP unexpected non-AKP crv parameter",
			jwk:  rawJWK{"kid": "k1", "kty": "AKP", "alg": jwa.MLDSA44().String(), "pub": validAKP["pub"], "crv": "Ed25519"},
		},
		{
			name: "RSA key with ML-DSA alg",
			jwk:  rawJWK{"kid": "k1", "kty": "RSA", "alg": jwa.MLDSA44().String(), "n": testJWK["n"], "e": testJWK["e"]},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(rawJWKS{Keys: []rawJWK{tt.jwk}})
			if err != nil {
				t.Fatalf("json.Marshal failed: %v", err)
			}
			set, err := parseAndFilterJWKS(data, slog.New(slog.DiscardHandler))
			if err == nil {
				t.Fatalf("Expected error for %s, got valid set (len=%d)", tt.name, set.Len())
			}
		})
	}
}
