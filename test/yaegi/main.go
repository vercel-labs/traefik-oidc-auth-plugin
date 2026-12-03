// Command yaegi exercises the Vercel OIDC Traefik plugin end-to-end inside the Yaegi v2 interpreter with Traefik's plugin restrictions (-restricted -aot)
package main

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
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	plugin "github.com/vercel-labs/traefik-oidc-auth-plugin"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err, "generate RSA key")

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "generate P-256 key")

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	must(err, "generate Ed25519 key")

	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	must(err, "generate ML-DSA-44 key")

	otherMLDSA44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	must(err, "generate secondary ML-DSA-44 key")

	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	must(err, "generate ML-DSA-65 key")

	mldsa87Key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	must(err, "generate ML-DSA-87 key")

	ecBytes, err := ecKey.PublicKey.Bytes()
	must(err, "encode P-256 public key")

	jwks := plugin.JWKS{
		Keys: []plugin.JWK{
			{
				Kid: "kid-rs256",
				Kty: "RSA",
				Use: "sig",
				Alg: "RS256",
				N:   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
			},
			{
				Kid: "kid-es256",
				Kty: "EC",
				Use: "sig",
				Alg: "ES256",
				Crv: "P-256",
				X:   base64.RawURLEncoding.EncodeToString(ecBytes[1:33]),
				Y:   base64.RawURLEncoding.EncodeToString(ecBytes[33:65]),
			},
			{
				Kid: "kid-eddsa",
				Kty: "OKP",
				Use: "sig",
				Alg: "EdDSA",
				Crv: "Ed25519",
				X:   base64.RawURLEncoding.EncodeToString(edPub),
			},
			mldsaJWK("kid-mldsa44", mldsa44Key.PublicKey()),
			mldsaJWK("kid-mldsa65", mldsa65Key.PublicKey()),
			mldsaJWK("kid-mldsa87", mldsa87Key.PublicKey()),
		},
	}

	var jwksHits atomic.Int32
	jwksServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/test-team/.well-known/jwks" {
			http.NotFound(w, r)
			return
		}
		jwksHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer jwksServer.Close()

	origTransport := http.DefaultTransport
	defer func() {
		http.DefaultTransport = origTransport
	}()
	http.DefaultTransport = jwksServer.Client().Transport

	const (
		teamSlug    = "test-team"
		projectName = "web-*|api"
		environment = "production|preview"
		audience    = "traefik-vercel-auth:yaegi-cli"
	)
	issuer := jwksServer.URL + "/" + teamSlug

	cfg := plugin.CreateConfig()
	cfg.Issuer = issuer
	cfg.TeamSlug = teamSlug
	cfg.ProjectName = projectName
	cfg.Environment = environment
	cfg.Audience = audience

	var upstreamCalls atomic.Int32
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler, err := plugin.New(ctx, next, cfg, "yaegi-cli-test")
	must(err, "plugin.New")

	now := time.Now()
	validSub := "owner:test-team:project:web-app:environment:production"

	sign := func(method jwt.SigningMethod, kid string, key any, sub string, aud string, extra string) string {
		claims := jwt.MapClaims{
			"iss": issuer,
			"sub": sub,
			"aud": aud,
			"exp": now.Add(time.Hour).Unix(),
			"iat": now.Unix(),
		}
		if extra != "" {
			claims["extra"] = extra
		}
		tok := jwt.NewWithClaims(method, claims)
		tok.Header["kid"] = kid
		s, signErr := tok.SignedString(key)
		must(signErr, "sign "+method.Alg())
		return s
	}

	mldsa65Token := sign(plugin.SigningMethodMLDSA65, "kid-mldsa65", mldsa65Key, validSub, audience, "")
	parts := strings.Split(mldsa65Token, ".")
	tamperedMLDSA65 := parts[0] + "." + parts[1] + ".A" + parts[2][1:]
	if parts[2][0] == 'A' {
		tamperedMLDSA65 = parts[0] + "." + parts[1] + ".B" + parts[2][1:]
	}

	largeMLDSA87 := sign(plugin.SigningMethodMLDSA87, "kid-mldsa87", mldsa87Key, validSub, audience, strings.Repeat("x", 2500))
	if len(largeMLDSA87) <= 8192 {
		panic(fmt.Sprintf("expected large ML-DSA-87 token > 8192 bytes, got %d", len(largeMLDSA87)))
	}

	hs256Tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": issuer,
		"sub": validSub,
		"aud": audience,
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
	})
	hs256Tok.Header["kid"] = "kid-rs256"
	hs256String, err := hs256Tok.SignedString(rsaKey.N.Bytes())
	must(err, "sign HS256")

	cases := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{
			name:       "missing token",
			authHeader: "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "valid RS256 token",
			authHeader: "Bearer " + sign(jwt.SigningMethodRS256, "kid-rs256", rsaKey, validSub, audience, ""),
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid ES256 token",
			authHeader: "Bearer " + sign(jwt.SigningMethodES256, "kid-es256", ecKey, validSub, audience, ""),
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid EdDSA token",
			authHeader: "Bearer " + sign(jwt.SigningMethodEdDSA, "kid-eddsa", edPriv, validSub, audience, ""),
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid ML-DSA-44 token",
			authHeader: "Bearer " + sign(plugin.SigningMethodMLDSA44, "kid-mldsa44", mldsa44Key, validSub, audience, ""),
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid ML-DSA-65 token",
			authHeader: "Bearer " + mldsa65Token,
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid ML-DSA-65 cached repeat",
			authHeader: "Bearer " + mldsa65Token,
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid large ML-DSA-87 token (>8 KiB)",
			authHeader: "Bearer " + largeMLDSA87,
			wantStatus: http.StatusOK,
		},
		{
			name:       "tampered ML-DSA-65 signature",
			authHeader: "Bearer " + tamperedMLDSA65,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "ML-DSA-44 wrong key",
			authHeader: "Bearer " + sign(plugin.SigningMethodMLDSA44, "kid-mldsa44", otherMLDSA44Key, validSub, audience, ""),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "ML-DSA-44 token referencing ML-DSA-65 kid",
			authHeader: "Bearer " + sign(plugin.SigningMethodMLDSA44, "kid-mldsa65", mldsa44Key, validSub, audience, ""),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "ML-DSA-44 wrong audience",
			authHeader: "Bearer " + sign(plugin.SigningMethodMLDSA44, "kid-mldsa44", mldsa44Key, validSub, "wrong-audience", ""),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "ML-DSA-44 wrong project in subject",
			authHeader: "Bearer " + sign(plugin.SigningMethodMLDSA44, "kid-mldsa44", mldsa44Key, "owner:test-team:project:other:environment:production", audience, ""),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "disallowed HS256 algorithm",
			authHeader: "Bearer " + hs256String,
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tc := range cases {
		before := upstreamCalls.Load()
		req := httptest.NewRequest(http.MethodGet, "https://example.com/protected", nil)
		if tc.authHeader != "" {
			req.Header.Set("Authorization", tc.authHeader)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != tc.wantStatus {
			panic(fmt.Sprintf("%s: got status %d (%q), want %d", tc.name, rec.Code, rec.Body.String(), tc.wantStatus))
		}
		gotUpstreamCalled := upstreamCalls.Load() > before
		wantUpstreamCalled := tc.wantStatus == http.StatusOK
		if gotUpstreamCalled != wantUpstreamCalled {
			panic(fmt.Sprintf("%s: upstream called = %v, want %v", tc.name, gotUpstreamCalled, wantUpstreamCalled))
		}
	}

	if jwksHits.Load() != 1 {
		panic(fmt.Sprintf("expected 1 JWKS fetch, got %d", jwksHits.Load()))
	}

	verifyAKPValidation(mldsa44Key)
	verifyRFC9964Vector()

	fmt.Printf("PASS: %d Yaegi v2 HTTP checks + AKP/RFC 9964 checks succeeded.\n", len(cases))
}

func verifyAKPValidation(mldsa44Key *mldsa.PrivateKey) {
	valid := mldsaJWK("kid-akp", mldsa44Key.PublicKey())
	if _, err := valid.ToVerificationKey(); err != nil {
		panic(fmt.Sprintf("valid AKP JWK failed: %v", err))
	}

	invalidJWKs := []struct {
		name string
		jwk  plugin.JWK
	}{
		{
			name: "AKP missing alg",
			jwk:  plugin.JWK{Kid: "k1", Kty: "AKP", Pub: valid.Pub},
		},
		{
			name: "AKP with forbidden priv",
			jwk:  plugin.JWK{Kid: "k1", Kty: "AKP", Alg: "ML-DSA-44", Pub: valid.Pub, Priv: base64.RawURLEncoding.EncodeToString(mldsa44Key.Bytes())},
		},
		{
			name: "AKP mismatched alg and pub size",
			jwk:  plugin.JWK{Kid: "k1", Kty: "AKP", Alg: "ML-DSA-65", Pub: valid.Pub},
		},
	}

	for _, tc := range invalidJWKs {
		if _, err := tc.jwk.ToVerificationKey(); err == nil {
			panic(fmt.Sprintf("expected error for %s, got nil", tc.name))
		}
	}
}

func verifyRFC9964Vector() {
	// RFC 9964 Appendix A.1 Figure 3 (ML-DSA-44) deterministic vector
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, mldsa.PrivateKeySize))
	must(err, "RFC 9964 NewPrivateKey")

	const signingInput = "eyJhbGciOiJNTC1EU0EtNDQiLCJraWQiOiJUNHhsNzBTN01UNlplcTZyOVY5ZlBKR1ZuNzZ3Zm5YSjIxLWd5bzBHdTZvIn0.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4"
	sig, err := sk.SignDeterministic([]byte(signingInput), nil)
	must(err, "RFC 9964 SignDeterministic")

	if err := plugin.SigningMethodMLDSA44.Verify(signingInput, sig, sk.PublicKey()); err != nil {
		panic(fmt.Sprintf("RFC 9964 Verify failed under Yaegi: %v", err))
	}
}

func mldsaJWK(kid string, pub *mldsa.PublicKey) plugin.JWK {
	return plugin.JWK{
		Kid: kid,
		Kty: "AKP",
		Use: "sig",
		Alg: pub.Parameters().String(),
		Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes()),
	}
}

func must(err error, action string) {
	if err != nil {
		panic(fmt.Sprintf("%s failed: %v", action, err))
	}
}
