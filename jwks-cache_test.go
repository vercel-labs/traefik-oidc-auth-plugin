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
)

var (
	testRSAKey *rsa.PrivateKey
	testJWK    JWK
)

func init() {
	// Generate a test RSA key once for all tests
	var err error
	testRSAKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("Failed to generate test RSA key: %v", err))
	}

	// Encode modulus as base64url
	nBytes := testRSAKey.N.Bytes()
	n := base64.RawURLEncoding.EncodeToString(nBytes)

	// Encode exponent as base64url
	eBytes := big.NewInt(int64(testRSAKey.E)).Bytes()
	e := base64.RawURLEncoding.EncodeToString(eBytes)

	testJWK = JWK{
		Kid: "test-kid",
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		N:   n,
		E:   e,
	}
}

func TestJWKSCache_GetPublicKey_CacheHit(t *testing.T) {
	// Mock JWKS response
	jwks := JWKS{
		Keys: []JWK{testJWK},
	}

	calls := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := &jwksCache{
		log:      slog.Default(),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	// First call should trigger a refresh
	vk1, err := cache.GetPublicKey(t.Context(), "test-kid")
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}
	if vk1 == nil {
		t.Fatal("Expected public key, got nil")
	}
	if calls.Load() != 1 {
		t.Fatalf("Expected server to be called once, but got %d calls", calls.Load())
	}

	// Second call should use cache (no HTTP request)
	vk2, err := cache.GetPublicKey(t.Context(), "test-kid")
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}
	if vk2 == nil {
		t.Fatal("Expected public key, got nil")
	}
	if calls.Load() != 1 {
		t.Fatalf("Expected server to be called once, but got %d calls", calls.Load())
	}

	pk1, ok := vk1.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("Expected *rsa.PublicKey, got %T", vk1.PublicKey)
	}
	pk2, ok := vk2.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("Expected *rsa.PublicKey, got %T", vk2.PublicKey)
	}

	// Should be the same key
	if pk1.N.Cmp(pk2.N) != 0 || pk1.E != pk2.E {
		t.Error("Expected same public key from cache")
	}
}

func TestJWKSCache_GetPublicKey_KeyNotFound(t *testing.T) {
	// Mock JWKS response with different kid
	differentJWK := testJWK
	differentJWK.Kid = "different-kid"
	jwks := JWKS{
		Keys: []JWK{differentJWK},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := &jwksCache{
		log:      slog.Default(),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	// Should trigger refresh but not find the requested key
	pk, err := cache.GetPublicKey(t.Context(), "test-kid")
	if err == nil {
		t.Fatal("Expected error for key not found")
	}
	if pk != nil {
		t.Error("Expected nil public key")
	}
}

func TestJWKSCache_GetPublicKey_EmptyKid(t *testing.T) {
	cache := &jwksCache{
		log:      slog.Default(),
		client:   &http.Client{},
		endpoint: "http://example.com",
		cache:    make(map[string]*VerificationKey),
	}

	_, err := cache.GetPublicKey(t.Context(), "")
	if err == nil {
		t.Fatal("Expected error for empty kid")
	}
}

func TestJWKSCache_GetPublicKey_ContextCancellation(t *testing.T) {
	// Mock server with delay
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{}})
	}))
	defer server.Close()

	cache := &jwksCache{
		log:      slog.Default(),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	_, err := cache.GetPublicKey(ctx, "test-kid")
	if err == nil {
		t.Fatal("Expected error due to context cancellation")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Unexpected error: %v", err)
	}
}

func TestJWKSCache_SingleInFlightRefresh(t *testing.T) {

	// Mock JWKS response
	jwks := JWKS{
		Keys: []JWK{testJWK},
	}

	requestCount := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)

		// Add delay to simulate network latency
		time.Sleep(50 * time.Millisecond)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := &jwksCache{
		log:      slog.Default(),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	const numGoroutines = 10

	// Start multiple concurrent requests for the same key
	var wg sync.WaitGroup
	results := make([]*VerificationKey, numGoroutines)
	errors := make([]error, numGoroutines)

	for i := range numGoroutines {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			pk, err := cache.GetPublicKey(t.Context(), "test-kid")
			results[index] = pk
			errors[index] = err
		}(i)
	}

	wg.Wait()

	// Verify all requests succeeded
	for i, err := range errors {
		if err != nil {
			t.Errorf("Goroutine %d got error: %v", i, err)
		}
	}

	// Verify all got the same key
	var firstRSA *rsa.PublicKey
	for i, vk := range results {
		if vk == nil {
			t.Errorf("Goroutine %d got nil key", i)
			continue
		}
		pk, ok := vk.PublicKey.(*rsa.PublicKey)
		if !ok {
			t.Errorf("Goroutine %d got unexpected key type %T", i, vk.PublicKey)
			continue
		}
		if firstRSA == nil {
			firstRSA = pk
		} else if pk.N.Cmp(firstRSA.N) != 0 || pk.E != firstRSA.E {
			t.Errorf("Goroutine %d got different key", i)
		}
	}

	// Verify only ONE HTTP request was made
	if requestCount.Load() != 1 {
		t.Errorf("Expected exactly 1 HTTP request, got: %d", requestCount.Load())
	}
}

func TestJWKSCache_RefreshTooSoon(t *testing.T) {
	jwks := JWKS{
		Keys: []JWK{testJWK},
	}

	requestCount := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := &jwksCache{
		log:      slog.Default(),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	// First request should trigger refresh
	pk1, err := cache.GetPublicKey(t.Context(), "test-kid")
	if err != nil {
		t.Fatalf("First request failed: %v", err)
	}
	if pk1 == nil {
		t.Fatal("Expected public key")
	}

	// Clear cache to force refresh attempt
	cache.mu.Lock()
	cache.cache = make(map[string]*VerificationKey)
	cache.mu.Unlock()

	// Second request immediately after should not trigger refresh (too soon)
	pk2, err := cache.GetPublicKey(t.Context(), "test-kid")
	if err == nil {
		t.Error("Expected error due to refresh too soon")
	}
	if pk2 != nil {
		t.Error("Expected nil key")
	}

	// Should still be only 1 request
	if requestCount.Load() != 1 {
		t.Errorf("Expected exactly 1 HTTP request, got: %d", requestCount.Load())
	}
}

func TestJWKSCache_ConcurrentRefreshWithCancellation(t *testing.T) {
	jwks := JWKS{
		Keys: []JWK{testJWK},
	}

	requestCount := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)

		// Simulate slow response
		time.Sleep(500 * time.Millisecond)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()

	cache := &jwksCache{
		log:      slog.Default(),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	const numGoroutines = 5
	var wg sync.WaitGroup
	results := make([]*VerificationKey, numGoroutines)
	errors := make([]error, numGoroutines)

	// Start multiple concurrent requests, some with cancellation
	for i := range numGoroutines {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()

			var ctx context.Context
			var cancel context.CancelFunc

			if index < 2 {
				// First two goroutines get cancelled
				ctx, cancel = context.WithTimeout(t.Context(), 500*time.Millisecond)
				defer cancel()
			} else {
				// Rest wait for completion
				ctx = t.Context()
			}

			pk, err := cache.GetPublicKey(ctx, "test-kid")
			results[index] = pk
			errors[index] = err
		}(i)
	}

	wg.Wait()

	// First two should have context-related errors
	for i := range 2 {
		if errors[i] == nil {
			t.Errorf("Goroutine %d should have an error due to context cancellation", i)
		}
		if results[i] != nil {
			t.Errorf("Goroutine %d should have nil result", i)
		}
	}

	// Rest should succeed
	for i := 2; i < numGoroutines; i++ {
		if errors[i] != nil {
			t.Errorf("Goroutine %d should succeed, got error: %v", i, errors[i])
		}
		if results[i] == nil {
			t.Errorf("Goroutine %d should have non-nil result", i)
		}
	}

	// Should still be only 1 HTTP request
	if requestCount.Load() != 1 {
		t.Errorf("Expected exactly 1 HTTP request, got: %d", requestCount.Load())
	}
}

func TestJWKSCache_HTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	cache := &jwksCache{
		log:      slog.Default(),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	_, err := cache.GetPublicKey(t.Context(), "test-kid")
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

	cache := &jwksCache{
		log:      slog.Default(),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	_, err := cache.GetPublicKey(t.Context(), "test-kid")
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

	cache := &jwksCache{
		log:      slog.New(slog.DiscardHandler),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	_, err := cache.GetPublicKey(t.Context(), "test-kid")
	if err == nil {
		t.Fatal("Expected error for oversized JWKS response, got nil")
	}
}

func TestJWKSCache_EmptyKeySetPreservesExistingCache(t *testing.T) {
	returnEmpty := &atomic.Bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if returnEmpty.Load() {
			_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{}})
			return
		}
		_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{testJWK}})
	}))
	defer server.Close()

	cache := &jwksCache{
		log:      slog.New(slog.DiscardHandler),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	// Populate initial cache
	vk, err := cache.GetPublicKey(t.Context(), "test-kid")
	if err != nil || vk == nil {
		t.Fatalf("Expected initial key fetch to succeed, got key=%v, err=%v", vk, err)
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

	// Previously cached key must still be intact
	vkAfter, err := cache.GetPublicKey(t.Context(), "test-kid")
	if err != nil || vkAfter == nil {
		t.Fatalf("Expected existing cached key to be preserved, got key=%v, err=%v", vkAfter, err)
	}
}

func ecPublicKeyToJWK(kid string, alg string, pub *ecdsa.PublicKey) JWK {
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

	return JWK{
		Kid: kid,
		Kty: "EC",
		Use: "sig",
		Alg: alg,
		Crv: crv,
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

func ed25519PublicKeyToJWK(kid string, alg string, pub ed25519.PublicKey) JWK {
	return JWK{
		Kid: kid,
		Kty: "OKP",
		Use: "sig",
		Alg: alg,
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(pub),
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

	rsaPS256 := testJWK
	rsaPS256.Kid = "rsa-ps256"
	rsaPS256.Alg = "PS256"

	rsaNoAlgNoUse := testJWK
	rsaNoAlgNoUse.Kid = "rsa-no-alg-no-use"
	rsaNoAlgNoUse.Alg = ""
	rsaNoAlgNoUse.Use = ""

	ec256JWK := ecPublicKeyToJWK("ec-p256", "ES256", &ec256Key.PublicKey)
	ec384NoAlgJWK := ecPublicKeyToJWK("ec-p384-no-alg", "", &ec384Key.PublicKey)
	ec521JWK := ecPublicKeyToJWK("ec-p521", "ES512", &ec521Key.PublicKey)
	edJWK := ed25519PublicKeyToJWK("ed25519", "EdDSA", edPub)
	edNoAlgJWK := ed25519PublicKeyToJWK("ed25519-no-alg", "", edPub)
	mldsa44JWK := mldsaPublicKeyToJWK("mldsa-44", mldsa44Key.PublicKey())
	mldsa65JWK := mldsaPublicKeyToJWK("mldsa-65", mldsa65Key.PublicKey())
	mldsa65JWK.Use = ""
	mldsa87JWK := mldsaPublicKeyToJWK("mldsa-87", mldsa87Key.PublicKey())

	// Invalid / disallowed keys that must be skipped without breaking valid keys
	octHS256 := JWK{
		Kid: "sym-hs256",
		Kty: "oct",
		Use: "sig",
		Alg: "HS256",
	}
	rsaHS256 := testJWK
	rsaHS256.Kid = "rsa-hs256"
	rsaHS256.Alg = "HS256"

	rsaNone := testJWK
	rsaNone.Kid = "rsa-none"
	rsaNone.Alg = "none"

	encKey := ecPublicKeyToJWK("ec-enc", "ES256", &ec256Key.PublicKey)
	encKey.Use = "enc"

	ecWrongAlg := ecPublicKeyToJWK("ec-wrong-alg", "ES384", &ec256Key.PublicKey)

	ecOffCurve := ecPublicKeyToJWK("ec-off-curve", "ES256", &ec256Key.PublicKey)
	zeroCoord := make([]byte, 32)
	ecOffCurve.X = base64.RawURLEncoding.EncodeToString(zeroCoord)
	ecOffCurve.Y = base64.RawURLEncoding.EncodeToString(zeroCoord)

	akpNoAlg := mldsaPublicKeyToJWK("akp-no-alg", mldsa44Key.PublicKey())
	akpNoAlg.Alg = ""

	akpWithPriv := mldsaPublicKeyToJWK("akp-with-priv", mldsa44Key.PublicKey())
	akpWithPriv.Priv = base64.RawURLEncoding.EncodeToString(mldsa44Key.Bytes())

	akpWrongAlg := mldsaPublicKeyToJWK("akp-wrong-alg", mldsa44Key.PublicKey())
	akpWrongAlg.Alg = algMLDSA65

	jwks := JWKS{
		Keys: []JWK{
			testJWK,
			rsaPS256,
			rsaNoAlgNoUse,
			ec256JWK,
			ec384NoAlgJWK,
			ec521JWK,
			edJWK,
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

	cache := &jwksCache{
		log:      slog.New(slog.DiscardHandler),
		client:   server.Client(),
		endpoint: server.URL,
		cache:    make(map[string]*VerificationKey),
	}

	validKids := []string{
		"test-kid",
		"rsa-ps256",
		"rsa-no-alg-no-use",
		"ec-p256",
		"ec-p384-no-alg",
		"ec-p521",
		"ed25519",
		"ed25519-no-alg",
		"mldsa-44",
		"mldsa-65",
		"mldsa-87",
	}
	for _, kid := range validKids {
		vk, err := cache.GetPublicKey(t.Context(), kid)
		if err != nil {
			t.Errorf("Expected key %q to be cached, got error: %v", kid, err)
			continue
		}
		if vk == nil || vk.PublicKey == nil {
			t.Errorf("Expected non-nil public key for %q", kid)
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
	for _, kid := range skippedKids {
		cache.mu.RLock()
		_, exists := cache.cache[kid]
		cache.mu.RUnlock()
		if exists {
			t.Errorf("Expected invalid/disallowed key %q to be skipped, but it was cached", kid)
		}
	}
}

func TestJWK_ToVerificationKey_ValidationErrors(t *testing.T) {
	ec256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate P-256 key: %v", err)
	}
	validEC := ecPublicKeyToJWK("ec", "ES256", &ec256Key.PublicKey)

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}
	validOKP := ed25519PublicKeyToJWK("okp", "EdDSA", edPub)

	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA-44 key: %v", err)
	}
	validAKP := mldsaPublicKeyToJWK("akp", mldsa44Key.PublicKey())

	tests := []struct {
		name string
		jwk  JWK
	}{
		{
			name: "unsupported kty oct",
			jwk:  JWK{Kid: "k1", Kty: "oct", Alg: "HS256"},
		},
		{
			name: "none algorithm",
			jwk:  JWK{Kid: "k1", Kty: "RSA", Alg: "none", N: testJWK.N, E: testJWK.E},
		},
		{
			name: "HS384 algorithm",
			jwk:  JWK{Kid: "k1", Kty: "RSA", Alg: "HS384", N: testJWK.N, E: testJWK.E},
		},
		{
			name: "RSA key with EC algorithm",
			jwk:  JWK{Kid: "k1", Kty: "RSA", Alg: "ES256", N: testJWK.N, E: testJWK.E},
		},
		{
			name: "RSA missing modulus",
			jwk:  JWK{Kid: "k1", Kty: "RSA", Alg: "RS256", E: testJWK.E},
		},
		{
			name: "RSA exponent too small",
			jwk:  JWK{Kid: "k1", Kty: "RSA", Alg: "RS256", N: testJWK.N, E: base64.RawURLEncoding.EncodeToString([]byte{1})},
		},
		{
			name: "EC unsupported curve",
			jwk:  JWK{Kid: "k1", Kty: "EC", Crv: "P-224", X: validEC.X, Y: validEC.Y},
		},
		{
			name: "EC truncated x coordinate",
			jwk:  JWK{Kid: "k1", Kty: "EC", Crv: "P-256", X: base64.RawURLEncoding.EncodeToString(make([]byte, 31)), Y: validEC.Y},
		},
		{
			name: "EC point not on curve",
			jwk: func() JWK {
				j := validEC
				xBytes := make([]byte, 32)
				xBytes[31] = 1
				yBytes := make([]byte, 32)
				yBytes[31] = 1
				j.X = base64.RawURLEncoding.EncodeToString(xBytes)
				j.Y = base64.RawURLEncoding.EncodeToString(yBytes)
				return j
			}(),
		},
		{
			name: "OKP unsupported curve X25519",
			jwk:  JWK{Kid: "k1", Kty: "OKP", Crv: "X25519", X: validOKP.X},
		},
		{
			name: "OKP unexpected y coordinate",
			jwk:  JWK{Kid: "k1", Kty: "OKP", Crv: "Ed25519", X: validOKP.X, Y: validOKP.X},
		},
		{
			name: "OKP wrong key length",
			jwk:  JWK{Kid: "k1", Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(make([]byte, 16))},
		},
		{
			name: "OKP mismatched alg",
			jwk:  JWK{Kid: "k1", Kty: "OKP", Crv: "Ed25519", Alg: "ES256", X: validOKP.X},
		},
		{
			name: "AKP missing required alg",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Pub: validAKP.Pub},
		},
		{
			name: "AKP missing required pub",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Alg: algMLDSA44},
		},
		{
			name: "AKP forbidden priv parameter in public key",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Alg: algMLDSA44, Pub: validAKP.Pub, Priv: base64.RawURLEncoding.EncodeToString(mldsa44Key.Bytes())},
		},
		{
			name: "AKP incompatible allowed alg EdDSA",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Alg: algEdDSA, Pub: validAKP.Pub},
		},
		{
			name: "AKP unsupported ML-DSA variant",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Alg: "ML-DSA-1024", Pub: validAKP.Pub},
		},
		{
			name: "AKP invalid base64url pub",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Alg: algMLDSA44, Pub: "not!valid!base64"},
		},
		{
			name: "AKP padded base64url pub rejected",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Alg: algMLDSA44, Pub: base64.URLEncoding.EncodeToString(mldsa44Key.PublicKey().Bytes())},
		},
		{
			name: "AKP wrong pub byte length for alg",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Alg: algMLDSA65, Pub: validAKP.Pub},
		},
		{
			name: "AKP unexpected non-AKP crv parameter",
			jwk:  JWK{Kid: "k1", Kty: "AKP", Alg: algMLDSA44, Pub: validAKP.Pub, Crv: "Ed25519"},
		},
		{
			name: "RSA key with ML-DSA alg",
			jwk:  JWK{Kid: "k1", Kty: "RSA", Alg: algMLDSA44, N: testJWK.N, E: testJWK.E},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vk, err := tt.jwk.ToVerificationKey()
			if err == nil {
				t.Fatalf("Expected error for %s, got key %+v", tt.name, vk)
			}
		})
	}
}
