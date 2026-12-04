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
	maxValidatedTokenCacheTTL = 5 * time.Minute
	maxInvalidTokenCacheSize  = 1000
	maxTokenLength            = 16 << 10 // 16KB
)

var errInvalidTokenCached = errors.New("token validation failed (cached)")

type tokenValidationCacheEntry struct {
	expiresAt time.Time
}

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
	v.tokenCacheMu.Lock()
	defer v.tokenCacheMu.Unlock()

	var purged int
	for tokenHash, entry := range v.tokenCache {
		if !now.Before(entry.expiresAt) {
			delete(v.tokenCache, tokenHash)
			purged++
		}
	}

	return purged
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
	v.tokenCacheMu.RLock()
	entry, ok := v.tokenCache[tokenHash]
	v.tokenCacheMu.RUnlock()
	if ok {
		// Return the cached result if present
		if now.Before(entry.expiresAt) {
			return nil
		}

		// Best-effort cleanup for stale entries
		v.tokenCacheMu.Lock()
		entry, ok = v.tokenCache[tokenHash]
		if ok && !now.Before(entry.expiresAt) {
			delete(v.tokenCache, tokenHash)
		}
		v.tokenCacheMu.Unlock()
	}

	// Check if this token recently failed validation
	if v.invalidTokenCache.get(tokenHash, now) {
		return errInvalidTokenCached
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
		cacheTTL := exp.Sub(now)
		if maxValidatedTokenCacheTTL < cacheTTL {
			cacheTTL = maxValidatedTokenCacheTTL
		}
		if cacheTTL > 0 {
			v.tokenCacheMu.Lock()
			v.tokenCache[tokenHash] = tokenValidationCacheEntry{
				expiresAt: now.Add(cacheTTL),
			}
			v.tokenCacheMu.Unlock()
		}
	}

	return nil
}
