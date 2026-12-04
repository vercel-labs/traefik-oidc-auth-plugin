// Command yaegi exercises the Vercel OIDC Traefik plugin end-to-end inside the Yaegi v2 interpreter with Traefik's plugin restrictions (-restricted -aot)
package main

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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"

	plugin "github.com/vercel-labs/traefik-oidc-auth-plugin"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err, "generate RSA key")

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "generate P-256 key")

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	must(err, "generate Ed25519 key")

	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	must(err, "generate ML-DSA-44 key")

	otherMLDSA44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	must(err, "generate secondary ML-DSA-44 key")

	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	must(err, "generate ML-DSA-65 key")

	mldsa87Key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	must(err, "generate ML-DSA-87 key")

	pubSet := jwk.NewSet()
	addPublicKey := func(kid string, alg jwa.SignatureAlgorithm, rawPriv any) {
		privJWK, importErr := jwk.Import[jwk.Key](rawPriv)
		must(importErr, "import "+kid)
		pubJWK, pubErr := jwk.PublicKeyOf(privJWK)
		must(pubErr, "publicKeyOf "+kid)
		must(pubJWK.Set(jwk.KeyIDKey, kid), "set kid "+kid)
		must(pubJWK.Set(jwk.KeyUsageKey, jwk.ForSignature.String()), "set use "+kid)
		if alg.String() != "" {
			must(pubJWK.Set(jwk.AlgorithmKey, alg), "set alg "+kid)
		}
		must(pubSet.AddKey(pubJWK), "addKey "+kid)
	}

	addPublicKey("kid-rs256", jwa.RS256(), rsaKey)
	addPublicKey("kid-es256", jwa.ES256(), ecKey)
	addPublicKey("kid-eddsa", jwa.EdDSA(), edPriv)
	addPublicKey("kid-ed25519", jwa.EdDSAEd25519(), edPriv)
	addPublicKey("kid-mldsa44", jwa.MLDSA44(), mldsa44Key)
	addPublicKey("kid-mldsa65", jwa.MLDSA65(), mldsa65Key)
	addPublicKey("kid-mldsa87", jwa.MLDSA87(), mldsa87Key)

	jwksPayload, err := json.Marshal(pubSet)
	must(err, "marshal JWKS")

	var jwksHits atomic.Int32
	jwksServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/test-team/.well-known/jwks" {
			http.NotFound(w, r)
			return
		}
		jwksHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=600")
		_, _ = w.Write(jwksPayload)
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

	sign := func(alg jwa.SignatureAlgorithm, kid string, key any, sub string, aud string, extra string) string {
		b := jwt.NewBuilder().
			Issuer(issuer).
			Subject(sub).
			Audience([]string{aud}).
			Expiration(now.Add(time.Hour)).
			IssuedAt(now)
		if extra != "" {
			b = b.Claim("extra", extra)
		}
		tok, buildErr := b.Build()
		must(buildErr, "build JWT "+alg.String())

		hdrs := jws.NewHeaders()
		must(hdrs.Set(jws.KeyIDKey, kid), "set kid "+kid)
		s, signErr := jwt.Sign(tok, jwt.WithKey(alg, key, jws.WithProtectedHeaders(hdrs)))
		must(signErr, "sign "+alg.String())
		return string(s)
	}

	mldsa65Token := sign(jwa.MLDSA65(), "kid-mldsa65", mldsa65Key, validSub, audience, "")
	parts := strings.Split(mldsa65Token, ".")
	tamperedMLDSA65 := parts[0] + "." + parts[1] + ".A" + parts[2][1:]
	if parts[2][0] == 'A' {
		tamperedMLDSA65 = parts[0] + "." + parts[1] + ".B" + parts[2][1:]
	}

	largeMLDSA87 := sign(jwa.MLDSA87(), "kid-mldsa87", mldsa87Key, validSub, audience, strings.Repeat("x", 2500))
	if len(largeMLDSA87) <= 8192 {
		panic(fmt.Sprintf("expected large ML-DSA-87 token > 8192 bytes, got %d", len(largeMLDSA87)))
	}

	hs256String := sign(jwa.HS256(), "kid-rs256", rsaKey.N.Bytes(), validSub, audience, "")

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
			authHeader: "Bearer " + sign(jwa.RS256(), "kid-rs256", rsaKey, validSub, audience, ""),
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid ES256 token",
			authHeader: "Bearer " + sign(jwa.ES256(), "kid-es256", ecKey, validSub, audience, ""),
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid EdDSA token",
			authHeader: "Bearer " + sign(jwa.EdDSA(), "kid-eddsa", edPriv, validSub, audience, ""),
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid Ed25519 (RFC 9864) token",
			authHeader: "Bearer " + sign(jwa.EdDSAEd25519(), "kid-ed25519", edPriv, validSub, audience, ""),
			wantStatus: http.StatusOK,
		},
		{
			name:       "valid ML-DSA-44 token",
			authHeader: "Bearer " + sign(jwa.MLDSA44(), "kid-mldsa44", mldsa44Key, validSub, audience, ""),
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
			authHeader: "Bearer " + sign(jwa.MLDSA44(), "kid-mldsa44", otherMLDSA44Key, validSub, audience, ""),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "ML-DSA-44 token referencing ML-DSA-65 kid",
			authHeader: "Bearer " + sign(jwa.MLDSA44(), "kid-mldsa65", mldsa44Key, validSub, audience, ""),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "ML-DSA-44 wrong audience",
			authHeader: "Bearer " + sign(jwa.MLDSA44(), "kid-mldsa44", mldsa44Key, validSub, "wrong-audience", ""),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "ML-DSA-44 wrong project in subject",
			authHeader: "Bearer " + sign(jwa.MLDSA44(), "kid-mldsa44", mldsa44Key, "owner:test-team:project:other:environment:production", audience, ""),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "disallowed HS256 algorithm",
			authHeader: "Bearer " + hs256String,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "whitespace-padded valid token rejected",
			authHeader: "Bearer  " + mldsa65Token,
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

	verifyRFC9964Vector()

	fmt.Printf("PASS: %d Yaegi v2 HTTP checks + RFC 9964 check succeeded.\n", len(cases))
}

func verifyRFC9964Vector() {
	// RFC 9964 Appendix A.1 Figure 3 (ML-DSA-44) deterministic vector
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, mldsa.PrivateKeySize))
	must(err, "RFC 9964 NewPrivateKey")

	pubJWK, err := jwk.Import[jwk.Key](sk.PublicKey())
	must(err, "RFC 9964 jwk.Import")

	thumbprint, err := pubJWK.Thumbprint(crypto.SHA256)
	must(err, "RFC 9964 Thumbprint")
	gotKid := base64.RawURLEncoding.EncodeToString(thumbprint)
	if gotKid != "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o" {
		panic(fmt.Sprintf("RFC 9964 thumbprint mismatch: got %q", gotKid))
	}

	const signingInput = "eyJhbGciOiJNTC1EU0EtNDQiLCJraWQiOiJUNHhsNzBTN01UNlplcTZyOVY5ZlBKR1ZuNzZ3Zm5YSjIxLWd5bzBHdTZvIn0.SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4"
	sig, err := sk.SignDeterministic([]byte(signingInput), nil)
	must(err, "RFC 9964 SignDeterministic")

	compactJWS := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	_, err = jws.Verify([]byte(compactJWS), jws.WithKey(jwa.MLDSA44(), pubJWK))
	if err != nil {
		panic(fmt.Sprintf("RFC 9964 jws.Verify failed under Yaegi: %v", err))
	}
}

func must(err error, action string) {
	if err != nil {
		panic(fmt.Sprintf("%s failed: %v", action, err))
	}
}
