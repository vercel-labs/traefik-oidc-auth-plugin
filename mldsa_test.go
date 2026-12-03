package traefik_oidc_auth_plugin

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func mldsaPublicKeyToJWK(kid string, pub *mldsa.PublicKey) JWK {
	return JWK{
		Kid: kid,
		Kty: "AKP",
		Use: "sig",
		Alg: pub.Parameters().String(),
		Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes()),
	}
}

func TestMLDSA_RFC9964_TestVectors(t *testing.T) {
	// RFC 9964 Appendix A.1 (Figures 3, 4, and 5) uses the 32-byte all-zero seed
	// and payload "It’s a dangerous business, Frodo, going out your door."
	zeroSeed := make([]byte, mldsa.PrivateKeySize)
	const expectedPayloadSegment = "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4"

	vectors := []struct {
		alg       string
		params    mldsa.Parameters
		kid       string
		pubPrefix string
		pubSuffix string
		headerSeg string
		sigPrefix string
		sigSuffix string
	}{
		{
			alg:       algMLDSA44,
			params:    mldsa.MLDSA44(),
			kid:       "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o",
			pubPrefix: "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMc",
			pubSuffix: "Dicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ",
			headerSeg: "eyJhbGciOiJNTC1EU0EtNDQiLCJraWQiOiJUNHhsNzBTN01UNlplcTZyOVY5ZlBKR1ZuNzZ3Zm5YSjIxLWd5bzBHdTZvIn0",
			sigPrefix: "knI1Q_9CIzLH5Xy94Kkc7WVKqZcAgtJ3mN",
			sigSuffix: "DzdKWVplcHJ6jKmrsbrEztHd9QAAAAAAAAAAAAAAABIfMEQ",
		},
		{
			alg:       algMLDSA65,
			params:    mldsa.MLDSA65(),
			kid:       "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM",
			pubPrefix: "QksvJn5Y1bO0TXGs_Gpla7JpUNV8YdsciAvPof6rRD8J",
			pubSuffix: "eUysWWtSGJ9mpxBvsyW1Juo",
			headerSeg: "eyJhbGciOiJNTC1EU0EtNjUiLCJraWQiOiJTdWl1MjlxYmZ1YUJhUjRBdHMtYzZYUUJlUEJfT3BBeEF3Y1RSXzBLWFZNIn0",
			sigPrefix: "zmO9_0bLgJAegoVNymfRo4nGPK5lVtSFGn",
			sigSuffix: "bB0NoUVWBmcY3pGC9TiY6f6Pn-FBUnQkuBhIyPtgAAAAAAAAAABgwVHCUv",
		},
		{
			alg:       algMLDSA87,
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
		t.Run(vec.alg, func(t *testing.T) {
			sk, err := mldsa.NewPrivateKey(vec.params, zeroSeed)
			if err != nil {
				t.Fatalf("NewPrivateKey(%s) failed: %v", vec.alg, err)
			}
			pubEncoded := base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
			if !strings.HasPrefix(pubEncoded, vec.pubPrefix) || !strings.HasSuffix(pubEncoded, vec.pubSuffix) {
				t.Fatalf("Public key encoding mismatch for %s", vec.alg)
			}

			// Verify RFC 9964 Section 4.1 / RFC 7638 JWK thumbprint matches RFC kid.
			thumbprintInput := `{"alg":"` + vec.alg + `","kty":"AKP","pub":"` + pubEncoded + `"}`
			thumbprintHash := sha256.Sum256([]byte(thumbprintInput))
			gotKid := base64.RawURLEncoding.EncodeToString(thumbprintHash[:])
			if gotKid != vec.kid {
				t.Fatalf("RFC 7638 thumbprint = %q, want %q", gotKid, vec.kid)
			}

			// Parse the AKP JWK through ToVerificationKey.
			jwk := JWK{
				Kid: vec.kid,
				Kty: "AKP",
				Alg: vec.alg,
				Pub: pubEncoded,
			}
			vk, err := jwk.ToVerificationKey()
			if err != nil {
				t.Fatalf("ToVerificationKey() failed: %v", err)
			}
			if !vk.AllowsAlg(vec.alg) {
				t.Fatalf("Expected AllowsAlg(%q) to be true", vec.alg)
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

			method := jwt.GetSigningMethod(vec.alg)
			if method == nil {
				t.Fatalf("Signing method %q is not registered", vec.alg)
			}
			if err := method.Verify(signingInput, rawSig, vk.PublicKey); err != nil {
				t.Fatalf("method.Verify() failed on RFC 9964 vector: %v", err)
			}
		})
	}
}

func TestSigningMethodMLDSA_SignAndVerify(t *testing.T) {
	methods := []struct {
		method *SigningMethodMLDSA
		params mldsa.Parameters
	}{
		{SigningMethodMLDSA44, mldsa.MLDSA44()},
		{SigningMethodMLDSA65, mldsa.MLDSA65()},
		{SigningMethodMLDSA87, mldsa.MLDSA87()},
	}

	keys := make(map[string]*mldsa.PrivateKey, len(methods))
	for _, m := range methods {
		sk, err := mldsa.GenerateKey(m.params)
		if err != nil {
			t.Fatalf("GenerateKey(%s) failed: %v", m.params, err)
		}
		keys[m.method.Alg()] = sk
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	for _, tc := range methods {
		t.Run(tc.method.Alg(), func(t *testing.T) {
			sk := keys[tc.method.Alg()]
			pk := sk.PublicKey()

			now := time.Now()
			claims := jwt.RegisteredClaims{
				Issuer:    "https://oidc.vercel.com/test-team",
				Subject:   "owner:test-team:project:test-project:environment:production",
				Audience:  jwt.ClaimStrings{"https://vercel.com/test-team"},
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				IssuedAt:  jwt.NewNumericDate(now),
			}

			tok := jwt.NewWithClaims(tc.method, claims)
			tok.Header["kid"] = "kid-" + tc.method.Alg()
			signed, err := tok.SignedString(sk)
			if err != nil {
				t.Fatalf("SignedString failed: %v", err)
			}

			parsed, err := jwt.Parse(signed, func(token *jwt.Token) (any, error) {
				return pk, nil
			}, jwt.WithValidMethods([]string{tc.method.Alg()}))
			if err != nil || !parsed.Valid {
				t.Fatalf("jwt.Parse failed for valid %s token: %v", tc.method.Alg(), err)
			}

			// Tampering with signature must fail verification.
			parts := strings.Split(signed, ".")
			sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatalf("DecodeString failed: %v", err)
			}
			sigBytes[0] ^= 0xff
			tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sigBytes)
			if _, err := jwt.Parse(tampered, func(token *jwt.Token) (any, error) {
				return pk, nil
			}, jwt.WithValidMethods([]string{tc.method.Alg()})); err == nil {
				t.Fatal("Expected tampered signature to fail verification")
			}

			// Truncated signature must fail verification.
			if err := tc.method.Verify("header.payload", sigBytes[:10], pk); !errors.Is(err, ErrMLDSAVerification) {
				t.Fatalf("Expected ErrMLDSAVerification for truncated signature, got %v", err)
			}

			// Signature created with non-empty FIPS 204 context must be rejected (RFC 9964 Section 3.1).
			ctxSig, err := sk.Sign(rand.Reader, []byte("header.payload"), &mldsa.Options{Context: "non-empty"})
			if err != nil {
				t.Fatalf("Sign with context failed: %v", err)
			}
			if err := tc.method.Verify("header.payload", ctxSig, pk); !errors.Is(err, ErrMLDSAVerification) {
				t.Fatalf("Expected ErrMLDSAVerification for non-empty context signature, got %v", err)
			}

			// Cross-parameter-set keys must be rejected for both Sign and Verify.
			for _, other := range methods {
				if other.method.Alg() == tc.method.Alg() {
					continue
				}
				otherSK := keys[other.method.Alg()]
				if _, err := tc.method.Sign("header.payload", otherSK); !errors.Is(err, jwt.ErrInvalidKey) {
					t.Fatalf("Expected ErrInvalidKey signing %s with %s key, got %v", tc.method.Alg(), other.method.Alg(), err)
				}
				if err := tc.method.Verify("header.payload", sigBytes, otherSK.PublicKey()); !errors.Is(err, jwt.ErrInvalidKey) {
					t.Fatalf("Expected ErrInvalidKey verifying %s with %s key, got %v", tc.method.Alg(), other.method.Alg(), err)
				}
			}

			// Invalid, nil, and zero-value keys must return errors without panicking.
			var typedNilPK *mldsa.PublicKey
			var typedNilSK *mldsa.PrivateKey
			if err := tc.method.Verify("header.payload", sigBytes, nil); !errors.Is(err, jwt.ErrInvalidKeyType) {
				t.Fatalf("Expected ErrInvalidKeyType for nil key, got %v", err)
			}
			if err := tc.method.Verify("header.payload", sigBytes, &rsaKey.PublicKey); !errors.Is(err, jwt.ErrInvalidKeyType) {
				t.Fatalf("Expected ErrInvalidKeyType for RSA public key, got %v", err)
			}
			if err := tc.method.Verify("header.payload", sigBytes, typedNilPK); !errors.Is(err, jwt.ErrInvalidKey) {
				t.Fatalf("Expected ErrInvalidKey for typed-nil *mldsa.PublicKey, got %v", err)
			}
			if err := tc.method.Verify("header.payload", sigBytes, &mldsa.PublicKey{}); !errors.Is(err, jwt.ErrInvalidKey) {
				t.Fatalf("Expected ErrInvalidKey for zero mldsa.PublicKey, got %v", err)
			}

			if _, err := tc.method.Sign("header.payload", nil); !errors.Is(err, jwt.ErrInvalidKeyType) {
				t.Fatalf("Expected ErrInvalidKeyType for nil sign key, got %v", err)
			}
			if _, err := tc.method.Sign("header.payload", rsaKey); !errors.Is(err, jwt.ErrInvalidKey) {
				t.Fatalf("Expected ErrInvalidKey for RSA private key, got %v", err)
			}
			if _, err := tc.method.Sign("header.payload", typedNilSK); !errors.Is(err, jwt.ErrInvalidKey) {
				t.Fatalf("Expected ErrInvalidKey for typed-nil *mldsa.PrivateKey, got %v", err)
			}
			if _, err := tc.method.Sign("header.payload", &mldsa.PrivateKey{}); !errors.Is(err, jwt.ErrInvalidKey) {
				t.Fatalf("Expected ErrInvalidKey for zero mldsa.PrivateKey, got %v", err)
			}
		})
	}

	var nilMethod *SigningMethodMLDSA
	if nilMethod.Alg() != "" {
		t.Fatalf("Expected empty Alg() on nil SigningMethodMLDSA, got %q", nilMethod.Alg())
	}
	if err := nilMethod.Verify("a.b", nil, nil); !errors.Is(err, jwt.ErrInvalidKeyType) {
		t.Fatalf("Expected ErrInvalidKeyType on nil SigningMethodMLDSA.Verify, got %v", err)
	}
	if _, err := nilMethod.Sign("a.b", nil); !errors.Is(err, jwt.ErrInvalidKeyType) {
		t.Fatalf("Expected ErrInvalidKeyType on nil SigningMethodMLDSA.Sign, got %v", err)
	}
}

func TestVerificationKey_AllowsAlg_EdgeCases(t *testing.T) {
	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	var typedNilMLDSA *mldsa.PublicKey
	cases := []struct {
		name string
		vk   *VerificationKey
		alg  string
		want bool
	}{
		{
			name: "ML-DSA-44 key without explicit Alg allows ML-DSA-44",
			vk:   &VerificationKey{PublicKey: mldsa44Key.PublicKey()},
			alg:  algMLDSA44,
			want: true,
		},
		{
			name: "ML-DSA-44 key without explicit Alg rejects ML-DSA-65",
			vk:   &VerificationKey{PublicKey: mldsa44Key.PublicKey()},
			alg:  algMLDSA65,
			want: false,
		},
		{
			name: "ML-DSA-44 key with mismatched explicit Alg rejects both",
			vk:   &VerificationKey{PublicKey: mldsa44Key.PublicKey(), Alg: algMLDSA65},
			alg:  algMLDSA65,
			want: false,
		},
		{
			name: "zero mldsa.PublicKey does not panic and returns false",
			vk:   &VerificationKey{PublicKey: &mldsa.PublicKey{}},
			alg:  algMLDSA44,
			want: false,
		},
		{
			name: "typed-nil *mldsa.PublicKey returns false",
			vk:   &VerificationKey{PublicKey: typedNilMLDSA},
			alg:  algMLDSA44,
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.vk.AllowsAlg(tc.alg); got != tc.want {
				t.Fatalf("AllowsAlg(%q) = %v, want %v", tc.alg, got, tc.want)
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

	jwks := JWKS{
		Keys: []JWK{
			mldsaPublicKeyToJWK("kid-mldsa44", mldsa44Key.PublicKey()),
			mldsaPublicKeyToJWK("kid-mldsa65", mldsa65Key.PublicKey()),
			mldsaPublicKeyToJWK("kid-mldsa87", mldsa87Key.PublicKey()),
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
	signToken := func(method jwt.SigningMethod, kid string, key any, extraData string, aud string) string {
		t.Helper()
		claims := jwt.MapClaims{
			"iss": issuer,
			"sub": validSubject,
			"aud": aud,
			"exp": now.Add(time.Hour).Unix(),
			"iat": now.Unix(),
		}
		if extraData != "" {
			claims["custom_data"] = extraData
		}
		tok := jwt.NewWithClaims(method, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatalf("SignedString(%s) failed: %v", method.Alg(), err)
		}
		return s
	}

	mldsa65Valid := signToken(SigningMethodMLDSA65, "kid-mldsa65", mldsa65Key, "", audience)
	parts := strings.Split(mldsa65Valid, ".")
	tamperedMLDSA65 := parts[0] + "." + parts[1] + ".A" + parts[2][1:]
	if parts[2][0] == 'A' {
		tamperedMLDSA65 = parts[0] + "." + parts[1] + ".B" + parts[2][1:]
	}

	// Build a claim set with ~2.5 KB of extra metadata so total JWT length exceeds 8192 bytes
	// (since ML-DSA-87 signature alone is ~6170 base64url chars) while staying under maxTokenLength.
	largeMLDSA87 := signToken(SigningMethodMLDSA87, "kid-mldsa87", mldsa87Key, strings.Repeat("x", 2500), audience)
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
			token:      signToken(SigningMethodMLDSA44, "kid-mldsa44", mldsa44Key, "", audience),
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
			token:      signToken(SigningMethodMLDSA44, "kid-mldsa44", otherMLDSA44Key, "", audience),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "rejects ML-DSA-44 token referencing ML-DSA-65 kid",
			token:      signToken(SigningMethodMLDSA44, "kid-mldsa65", mldsa44Key, "", audience),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "rejects ML-DSA-44 token with wrong audience",
			token:      signToken(SigningMethodMLDSA44, "kid-mldsa44", mldsa44Key, "", "wrong-audience"),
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
	localJWKS.AddKeyWithAlg("kid-mldsa87", mldsa87Key.PublicKey(), algMLDSA87)
	plugin2 := &VercelAuth{
		config:     cfg,
		jwks:       localJWKS,
		tokenCache: make(map[[32]byte]tokenValidationCacheEntry),
	}
	headerJSON, _ := json.Marshal(map[string]string{
		"typ": "JWT",
		"alg": "HashML-DSA-87-with-SHA512",
		"kid": "kid-mldsa87",
	})
	claimsJSON, _ := json.Marshal(jwt.MapClaims{
		"iss": issuer,
		"sub": validSubject,
		"aud": audience,
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
	})
	unregisteredToken := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON) + ".c2ln"
	if err := plugin2.validateToken(t.Context(), unregisteredToken); err == nil {
		t.Fatal("Expected unregistered HashML-DSA algorithm to be rejected")
	}
	if localJWKS.GetCalls() != 0 {
		t.Fatalf("Expected 0 JWKS lookups for unregistered algorithm, got %d", localJWKS.GetCalls())
	}
}
