package traefik_oidc_auth_plugin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
)

const (
	algRS256   = "RS256"
	algRS384   = "RS384"
	algRS512   = "RS512"
	algPS256   = "PS256"
	algPS384   = "PS384"
	algPS512   = "PS512"
	algES256   = "ES256"
	algES384   = "ES384"
	algES512   = "ES512"
	algEdDSA   = "EdDSA"
	algMLDSA44 = "ML-DSA-44"
	algMLDSA65 = "ML-DSA-65"
	algMLDSA87 = "ML-DSA-87"
)

// allowedSigningMethods lists all asymmetric JWS signing algorithms accepted by the plugin
// Symmetric (HS*) and unsecured ("none") algorithms are intentionally excluded
var allowedSigningMethods = []string{
	algRS256,
	algRS384,
	algRS512,
	algPS256,
	algPS384,
	algPS512,
	algES256,
	algES384,
	algES512,
	algEdDSA,
	algMLDSA44,
	algMLDSA65,
	algMLDSA87,
}

func isAllowedSigningAlg(alg string) bool {
	if alg == "" || strings.EqualFold(alg, "none") || strings.HasPrefix(strings.ToUpper(alg), "HS") {
		return false
	}

	switch alg {
	case algRS256, algRS384, algRS512,
		algPS256, algPS384, algPS512,
		algES256, algES384, algES512,
		algEdDSA,
		algMLDSA44, algMLDSA65, algMLDSA87:
		return true
	default:
		return false
	}
}

func isRSASigningAlg(alg string) bool {
	switch alg {
	case algRS256, algRS384, algRS512, algPS256, algPS384, algPS512:
		return true
	default:
		return false
	}
}

// VerificationKey holds a parsed asymmetric public key and any algorithm constraint from its JWK
type VerificationKey struct {
	PublicKey crypto.PublicKey
	Alg       string
}

// AllowsAlg reports whether this key can be used to verify a JWT signed with alg
func (vk *VerificationKey) AllowsAlg(alg string) bool {
	if vk == nil || vk.PublicKey == nil || !isAllowedSigningAlg(alg) {
		return false
	}
	if vk.Alg != "" && vk.Alg != alg {
		return false
	}

	switch pk := vk.PublicKey.(type) {
	case *rsa.PublicKey:
		return pk != nil && isRSASigningAlg(alg)
	case *ecdsa.PublicKey:
		if pk == nil {
			return false
		}
		switch pk.Curve {
		case elliptic.P256():
			return alg == algES256
		case elliptic.P384():
			return alg == algES384
		case elliptic.P521():
			return alg == algES512
		default:
			return false
		}
	case ed25519.PublicKey:
		return len(pk) == ed25519.PublicKeySize && alg == algEdDSA
	case *mldsa.PublicKey:
		if !isValidMLDSAPublicKey(pk) {
			return false
		}
		switch pk.Parameters() {
		case mldsa.MLDSA44():
			return alg == algMLDSA44
		case mldsa.MLDSA65():
			return alg == algMLDSA65
		case mldsa.MLDSA87():
			return alg == algMLDSA87
		default:
			return false
		}
	default:
		return false
	}
}

// JWK represents a JSON Web Key.
type JWK struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`

	// RSA key parameters
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	// EC and OKP key parameters
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`

	// AKP key parameters (RFC 9964)
	Pub  string `json:"pub,omitempty"`
	Priv string `json:"priv,omitempty"`
}

// ToVerificationKey parses a JWK into an asymmetric VerificationKey
func (jwk JWK) ToVerificationKey() (*VerificationKey, error) {
	if jwk.Alg != "" && !isAllowedSigningAlg(jwk.Alg) {
		return nil, fmt.Errorf("disallowed or unsupported JWK algorithm %q", jwk.Alg)
	}

	switch jwk.Kty {
	case "RSA":
		if jwk.Alg != "" && !isRSASigningAlg(jwk.Alg) {
			return nil, fmt.Errorf("algorithm %q is not compatible with RSA key", jwk.Alg)
		}
		pk, err := jwk.ToRSAPublicKey()
		if err != nil {
			return nil, err
		}
		return &VerificationKey{
			PublicKey: pk,
			Alg:       jwk.Alg,
		}, nil

	case "EC":
		pk, curveAlg, err := jwk.toECDSAPublicKey()
		if err != nil {
			return nil, err
		}
		if jwk.Alg != "" && jwk.Alg != curveAlg {
			return nil, fmt.Errorf("algorithm %q does not match EC curve %q (expected %q)", jwk.Alg, jwk.Crv, curveAlg)
		}
		return &VerificationKey{
			PublicKey: pk,
			Alg:       curveAlg,
		}, nil

	case "OKP":
		pk, curveAlg, err := jwk.toOKPPublicKey()
		if err != nil {
			return nil, err
		}
		if jwk.Alg != "" && jwk.Alg != curveAlg {
			return nil, fmt.Errorf("algorithm %q does not match OKP curve %q (expected %q)", jwk.Alg, jwk.Crv, curveAlg)
		}
		return &VerificationKey{
			PublicKey: pk,
			Alg:       curveAlg,
		}, nil

	case "AKP":
		pk, err := jwk.toAKPPublicKey()
		if err != nil {
			return nil, err
		}
		return &VerificationKey{
			PublicKey: pk,
			Alg:       jwk.Alg,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported key type %q", jwk.Kty)
	}
}

// ToRSAPublicKey converts an RSA JWK to an *rsa.PublicKey
func (jwk JWK) ToRSAPublicKey() (*rsa.PublicKey, error) {
	if jwk.N == "" || jwk.E == "" {
		return nil, errors.New("missing RSA modulus or exponent")
	}

	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		return nil, fmt.Errorf("failed to decode modulus: %w", err)
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.Sign() <= 0 {
		return nil, errors.New("invalid RSA modulus")
	}

	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		return nil, fmt.Errorf("failed to decode exponent: %w", err)
	}
	e := new(big.Int).SetBytes(eBytes)
	if !e.IsInt64() || e.Int64() < 2 || e.Int64() > math.MaxInt32 {
		return nil, errors.New("invalid RSA exponent")
	}

	return &rsa.PublicKey{
		N: n,
		E: int(e.Int64()),
	}, nil
}

func (jwk JWK) toECDSAPublicKey() (*ecdsa.PublicKey, string, error) {
	var (
		curve     elliptic.Curve
		coordSize int
		curveAlg  string
	)

	switch jwk.Crv {
	case "P-256":
		curve = elliptic.P256()
		coordSize = 32
		curveAlg = algES256
	case "P-384":
		curve = elliptic.P384()
		coordSize = 48
		curveAlg = algES384
	case "P-521":
		curve = elliptic.P521()
		coordSize = 66
		curveAlg = algES512
	default:
		return nil, "", fmt.Errorf("unsupported EC curve %q", jwk.Crv)
	}

	if jwk.X == "" || jwk.Y == "" {
		return nil, "", errors.New("missing EC x or y coordinate")
	}

	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, "", fmt.Errorf("failed to decode EC x coordinate: %w", err)
	}
	if len(xBytes) != coordSize {
		return nil, "", fmt.Errorf("invalid EC x coordinate length: got %d, want %d", len(xBytes), coordSize)
	}

	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, "", fmt.Errorf("failed to decode EC y coordinate: %w", err)
	}
	if len(yBytes) != coordSize {
		return nil, "", fmt.Errorf("invalid EC y coordinate length: got %d, want %d", len(yBytes), coordSize)
	}

	// Parse and validate that (X, Y) is a valid uncompressed point on the curve
	uncompressed := make([]byte, 1+2*coordSize)
	uncompressed[0] = 0x04
	copy(uncompressed[1:1+coordSize], xBytes)
	copy(uncompressed[1+coordSize:], yBytes)
	pk, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return nil, "", fmt.Errorf("invalid EC public key point: %w", err)
	}

	return pk, curveAlg, nil
}

func (jwk JWK) toOKPPublicKey() (ed25519.PublicKey, string, error) {
	switch jwk.Crv {
	case "Ed25519":
		if jwk.X == "" {
			return nil, "", errors.New("missing OKP x parameter")
		}
		if jwk.Y != "" {
			return nil, "", errors.New("unexpected y parameter for OKP key")
		}

		xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil {
			return nil, "", fmt.Errorf("failed to decode OKP x parameter: %w", err)
		}
		if len(xBytes) != ed25519.PublicKeySize {
			return nil, "", fmt.Errorf("invalid Ed25519 public key length: got %d, want %d", len(xBytes), ed25519.PublicKeySize)
		}

		return ed25519.PublicKey(xBytes), algEdDSA, nil
	default:
		return nil, "", fmt.Errorf("unsupported OKP curve %q", jwk.Crv)
	}
}

func (jwk JWK) toAKPPublicKey() (*mldsa.PublicKey, error) {
	// RFC 9964 Section 4: "alg" and "pub" are REQUIRED for all AKP keys, and "priv" MUST NOT be present in public keys.
	if jwk.Alg == "" {
		return nil, errors.New("missing alg parameter for AKP key")
	}
	if jwk.Pub == "" {
		return nil, errors.New("missing pub parameter for AKP key")
	}
	if jwk.Priv != "" {
		return nil, errors.New("unexpected priv parameter in public AKP key")
	}
	if jwk.N != "" || jwk.E != "" || jwk.Crv != "" || jwk.X != "" || jwk.Y != "" {
		return nil, errors.New("unexpected non-AKP parameters in AKP key")
	}

	var params mldsa.Parameters
	switch jwk.Alg {
	case algMLDSA44:
		params = mldsa.MLDSA44()
	case algMLDSA65:
		params = mldsa.MLDSA65()
	case algMLDSA87:
		params = mldsa.MLDSA87()
	default:
		return nil, fmt.Errorf("unsupported AKP algorithm %q", jwk.Alg)
	}

	pubBytes, err := base64.RawURLEncoding.DecodeString(jwk.Pub)
	if err != nil {
		return nil, fmt.Errorf("failed to decode AKP pub parameter: %w", err)
	}
	if len(pubBytes) != params.PublicKeySize() {
		return nil, fmt.Errorf("invalid %s public key length: got %d, want %d", jwk.Alg, len(pubBytes), params.PublicKeySize())
	}

	pk, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid %s public key: %w", jwk.Alg, err)
	}

	return pk, nil
}

// JWKS represents a JSON Web Key Set
type JWKS struct {
	Keys []JWK `json:"keys"`
}
