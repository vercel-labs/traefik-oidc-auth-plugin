package traefik_oidc_auth_plugin

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

const (
	maxValidatedTokenCacheTTL  = 5 * time.Minute
	maxValidatedTokenCacheSize = 4096
	maxInvalidTokenCacheSize   = 1000
	maxTokenLength             = 16 << 10 // 16KB
)

var errInvalidTokenCached = errors.New("token validation failed (cached)")

// extractToken extracts the JWT token from the request.
func (v *VercelAuth) extractToken(h http.Header) string {
	token := h.Get(v.config.TokenHeader)
	if token == "" {
		return ""
	}

	// Trim the Bearer prefix (case-insensitive) if found
	const (
		bearerPrefix = "bearer "
		prefixLen    = len(bearerPrefix)
	)
	if len(token) >= prefixLen && strings.ToLower(token[:prefixLen]) == bearerPrefix {
		return token[prefixLen:]
	}

	return token
}

func validatedTokenCacheKey(tokenString string) [32]byte {
	return sha256.Sum256([]byte(tokenString))
}

func (v *VercelAuth) purgeExpiredValidatedTokens(now time.Time) int {
	return v.tokenCache.purgeExpired(now)
}

// validateCompactJWS enforces strict RFC 7515 compact JWS syntax
func validateCompactJWS(tokenString string) error {
	dot1 := strings.IndexByte(tokenString, '.')
	if dot1 <= 0 {
		return errors.New("token is not a valid compact JWS")
	}

	rest := tokenString[dot1+1:]
	dot2 := strings.IndexByte(rest, '.')
	if dot2 <= 0 {
		return errors.New("token is not a valid compact JWS")
	}

	headerSeg := tokenString[:dot1]
	payloadSeg := rest[:dot2]
	sigSeg := rest[dot2+1:]

	if !isValidBase64URLSegment(headerSeg) || !isValidBase64URLSegment(payloadSeg) || !isValidBase64URLSegment(sigSeg) {
		return errors.New("token contains invalid compact JWS characters or encoding")
	}

	return nil
}

func isValidBase64URLSegment(seg string) bool {
	n := len(seg)
	if n == 0 || n%4 == 1 {
		return false
	}

	var lastVal byte
	for i := range n {
		c := seg[i]
		switch {
		case c >= 'A' && c <= 'Z':
			lastVal = c - 'A'
		case c >= 'a' && c <= 'z':
			lastVal = c - 'a' + 26
		case c >= '0' && c <= '9':
			lastVal = c - '0' + 52
		case c == '-':
			lastVal = 62
		case c == '_':
			lastVal = 63
		default:
			return false
		}
	}

	// Reject non-canonical non-zero trailing bits in the final base64url quantum (RFC 4648 §3.5)
	switch n % 4 {
	case 2:
		if lastVal&0x0f != 0 {
			return false
		}
	case 3:
		if lastVal&0x03 != 0 {
			return false
		}
	}

	return true
}

// validateToken validates the JWT token.
func (v *VercelAuth) validateToken(ctx context.Context, tokenString string) error {
	if tokenString == "" {
		return fmt.Errorf("token is empty")
	}
	if len(tokenString) > maxTokenLength {
		return fmt.Errorf("token exceeds maximum length of %d bytes", maxTokenLength)
	}

	tokenHash := validatedTokenCacheKey(tokenString)
	now := time.Now()

	// Check if we already validated this token recently
	if v.tokenCache.get(tokenHash, now) {
		return nil
	}

	// Check if this token recently failed validation
	if v.invalidTokenCache.get(tokenHash, now) {
		return errInvalidTokenCached
	}

	err := validateCompactJWS(tokenString)
	if err != nil {
		v.invalidTokenCache.put(tokenHash, now.Add(maxValidatedTokenCacheTTL))
		return err
	}

	keyProvider := jws.KeyProviderFunc(func(kpCtx context.Context, sink jws.KeySink, sig *jws.Signature, _ *jws.Message) error {
		hdrs := sig.ProtectedHeaders()
		if hdrs == nil {
			return errors.New("missing protected headers in token")
		}

		alg, hasAlg := hdrs.Algorithm()
		if !hasAlg || !isAllowedSigningAlg(alg) {
			return fmt.Errorf("disallowed signing algorithm %q", alg.String())
		}

		kid, hasKid := hdrs.KeyID()
		if !hasKid || kid == "" {
			return errors.New("missing kid in token header")
		}

		if v.jwks == nil {
			return errors.New("JWKS cache is not initialized")
		}

		key, err := v.jwks.GetKey(kpCtx, kid)
		if err != nil {
			return fmt.Errorf("failed to get public key: %w", err)
		}
		if !keyAllowsAlg(key, alg) {
			return fmt.Errorf("token algorithm %q is not compatible with key %q", alg.String(), kid)
		}

		sink.Key(alg, key)
		return nil
	})

	subjectValidator := jwt.ValidatorFunc(func(_ context.Context, tok jwt.Token) error {
		subject, hasSubject := tok.Subject()
		if !hasSubject || !v.config.subjectMatches(subject) {
			return errors.New("token has invalid subject")
		}
		return nil
	})

	token, err := jwt.Parse([]byte(tokenString),
		jwt.WithContext(ctx),
		jwt.WithKeyProvider(keyProvider),
		jwt.WithVerifyOption(jws.WithStrictECDSA(true)),
		jwt.WithAudience(v.config.TokenAudience()),
		jwt.WithIssuer(v.config.Issuer),
		jwt.WithAcceptableSkew(clockSkew),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithValidator(subjectValidator),
	)
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			// Cache validation failure up to the max cache TTL
			v.invalidTokenCache.put(tokenHash, now.Add(maxValidatedTokenCacheTTL))
		}

		return err
	}

	exp, ok := token.Expiration()
	if ok {
		cacheTTL := min(maxValidatedTokenCacheTTL, exp.Sub(now))
		if cacheTTL > 0 {
			v.tokenCache.put(tokenHash, now.Add(cacheTTL))
		}
	}

	return nil
}
