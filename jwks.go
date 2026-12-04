package traefik_oidc_auth_plugin

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"log/slog"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

func init() {
	// Reject small-order Ed25519 public keys (RFC 8032 / jwx security recommendation).
	_ = jwk.Settings(jwk.WithRejectSmallOrderEd25519Keys(true))
}

func isAllowedSigningAlg(alg jwa.SignatureAlgorithm) bool {
	if alg.IsSymmetric() {
		return false
	}

	switch alg {
	case jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512(),
		jwa.ES256(), jwa.ES384(), jwa.ES512(),
		jwa.EdDSA(), jwa.EdDSAEd25519(),
		jwa.MLDSA44(), jwa.MLDSA65(), jwa.MLDSA87():
		return true
	default:
		return false
	}
}

func isRSASigningAlg(alg jwa.SignatureAlgorithm) bool {
	switch alg {
	case jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512():
		return true
	default:
		return false
	}
}

func ecCurveAlg(crv jwa.EllipticCurveAlgorithm) (jwa.SignatureAlgorithm, bool) {
	switch crv {
	case jwa.P256():
		return jwa.ES256(), true
	case jwa.P384():
		return jwa.ES384(), true
	case jwa.P521():
		return jwa.ES512(), true
	default:
		return jwa.EmptySignatureAlgorithm(), false
	}
}

// keyAllowsAlg reports whether a validated public JWK can verify a JWT signed with alg.
func keyAllowsAlg(key jwk.Key, alg jwa.SignatureAlgorithm) bool {
	if key == nil || jwk.IsUnsupportedKey(key) || !isAllowedSigningAlg(alg) {
		return false
	}

	switch key.(type) {
	case jwk.SymmetricKey, jwk.RSAPrivateKey, jwk.ECDSAPrivateKey, jwk.OKPPrivateKey, jwk.AKPPrivateKey:
		return false
	}

	rawAlg, ok := key.Algorithm()
	if ok && rawAlg.String() != "" && rawAlg.String() != alg.String() {
		return false
	}

	switch k := key.(type) {
	case jwk.RSAPublicKey:
		return isRSASigningAlg(alg)

	case jwk.ECDSAPublicKey:
		crv, ok := k.Crv()
		if !ok {
			return false
		}

		curveAlg, ok := ecCurveAlg(crv)
		return ok && alg == curveAlg

	case jwk.OKPPublicKey:
		crv, ok := k.Crv()
		return ok && crv == jwa.Ed25519() && (alg == jwa.EdDSA() || alg == jwa.EdDSAEd25519())

	case jwk.AKPPublicKey:
		rawAlg, ok := k.Algorithm()
		if !ok || rawAlg.String() == "" {
			return false
		}

		switch alg {
		case jwa.MLDSA44(), jwa.MLDSA65(), jwa.MLDSA87():
			return rawAlg.String() == alg.String()
		default:
			return false
		}

	default:
		return false
	}
}

// validateVerificationJWK verifies that key is a well-formed asymmetric public JWK
// suitable for JWS signature verification and normalizes curve-bound algorithms.
func validateVerificationJWK(key jwk.Key) (jwk.Key, error) {
	if key == nil {
		return nil, errors.New("key is nil")
	}

	uk, ok := key.(jwk.UnsupportedKey)
	if ok {
		return nil, fmt.Errorf("unsupported key type %q: %w", uk.KeyType().String(), uk.Reason())
	}

	switch key.(type) {
	case jwk.SymmetricKey:
		return nil, errors.New("symmetric keys are not allowed in public JWKS")
	case jwk.RSAPrivateKey, jwk.ECDSAPrivateKey, jwk.OKPPrivateKey, jwk.AKPPrivateKey:
		return nil, errors.New("private key material is not allowed in public JWKS")
	}

	err := key.Validate()
	if err != nil {
		return nil, err
	}

	var (
		hasExplicitAlg bool
		explicitAlg    jwa.SignatureAlgorithm
	)
	rawAlg, ok := key.Algorithm()
	if ok && rawAlg.String() != "" {
		salg, ok := jwa.LookupSignatureAlgorithm(rawAlg.String())
		if !ok || !isAllowedSigningAlg(salg) {
			return nil, fmt.Errorf("disallowed or unsupported JWK algorithm %q", rawAlg.String())
		}

		hasExplicitAlg = true
		explicitAlg = salg
	}

	switch k := key.(type) {
	case jwk.RSAPublicKey:
		if hasExplicitAlg && !isRSASigningAlg(explicitAlg) {
			return nil, fmt.Errorf("algorithm %q is not compatible with RSA key", explicitAlg.String())
		}

		return key, nil

	case jwk.ECDSAPublicKey:
		crv, ok := k.Crv()
		if !ok {
			return nil, errors.New("missing EC crv parameter")
		}

		curveAlg, ok := ecCurveAlg(crv)
		if !ok {
			return nil, fmt.Errorf("unsupported EC curve %q", crv.String())
		}

		if hasExplicitAlg && explicitAlg != curveAlg {
			return nil, fmt.Errorf("algorithm %q does not match EC curve %q (expected %q)", explicitAlg.String(), crv.String(), curveAlg.String())
		}

		if !hasExplicitAlg {
			err = key.Set(jwk.AlgorithmKey, curveAlg)
			if err != nil {
				return nil, fmt.Errorf("failed to set inferred EC algorithm: %w", err)
			}
		}

		return key, nil

	case jwk.OKPPublicKey:
		crv, ok := k.Crv()
		if !ok {
			return nil, errors.New("missing OKP crv parameter")
		}

		if crv != jwa.Ed25519() {
			return nil, fmt.Errorf("unsupported OKP curve %q", crv.String())
		}

		if key.Has("y") {
			return nil, errors.New("unexpected y parameter for OKP key")
		}

		if hasExplicitAlg && explicitAlg != jwa.EdDSA() && explicitAlg != jwa.EdDSAEd25519() {
			return nil, fmt.Errorf("algorithm %q does not match OKP curve %q", explicitAlg.String(), crv.String())
		}

		return key, nil

	case jwk.AKPPublicKey:
		for _, forbidden := range []string{"n", "e", "crv", "x", "y", "d"} {
			if key.Has(forbidden) {
				return nil, fmt.Errorf("unexpected non-AKP parameter %q in AKP key", forbidden)
			}
		}

		if !hasExplicitAlg {
			return nil, errors.New("missing alg parameter for AKP key")
		}

		switch explicitAlg {
		case jwa.MLDSA44(), jwa.MLDSA65(), jwa.MLDSA87():
		default:
			return nil, fmt.Errorf("unsupported AKP algorithm %q", explicitAlg.String())
		}

		_, err = jwk.Export[*mldsa.PublicKey](key)
		if err != nil {
			return nil, fmt.Errorf("invalid %s public key: %w", explicitAlg.String(), err)
		}

		return key, nil

	default:
		return nil, fmt.Errorf("unsupported key type %q", key.KeyType().String())
	}
}

// parseAndFilterJWKS parses a JWKS payload and retains only valid asymmetric signature verification keys.
func parseAndFilterJWKS(data []byte, log *slog.Logger) (jwk.Set, error) {
	rawSet, err := jwk.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWKS: %w", err)
	}

	filtered := jwk.NewSet()
	for i := range rawSet.Len() {
		key, ok := rawSet.Key(i)
		if !ok {
			continue
		}

		kid, ok := key.KeyID()
		if !ok || kid == "" {
			if log != nil {
				log.Warn("Skipping key without kid")
			}
			continue
		}

		uk, ok := key.(jwk.UnsupportedKey)
		if ok {
			if log != nil {
				log.Warn("Skipping unsupported or invalid public key",
					slog.String("kid", kid),
					slog.String("kty", uk.KeyType().String()),
					slog.Any("error", uk.Reason()),
				)
			}
			continue
		}

		usage, ok := key.KeyUsage()
		if ok && usage != "" && usage != jwk.ForSignature.String() {
			if log != nil {
				log.Warn("Skipping key with use not 'sig'", slog.String("kid", kid), slog.String("use", usage))
			}
			continue
		}

		validatedKey, err := validateVerificationJWK(key)
		if err != nil {
			if log != nil {
				var algStr string
				rawAlg, hasAlg := key.Algorithm()
				if hasAlg {
					algStr = rawAlg.String()
				}
				log.Warn("Skipping unsupported or invalid public key",
					slog.String("kid", kid),
					slog.String("kty", key.KeyType().String()),
					slog.String("alg", algStr),
					slog.Any("error", err),
				)
			}
			continue
		}

		err = filtered.AddKey(validatedKey)
		if err != nil {
			return nil, fmt.Errorf("failed to add validated key %q: %w", kid, err)
		}
	}

	if filtered.Len() == 0 {
		return nil, errors.New("JWKS response contained no valid verification keys")
	}

	return filtered, nil
}
