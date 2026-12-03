package traefik_oidc_auth_plugin

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// ErrMLDSAVerification is returned when an ML-DSA signature fails verification.
var ErrMLDSAVerification = errors.New("mldsa verification error")

var zeroMLDSAPublicKey mldsa.PublicKey

// SigningMethodMLDSA implements the ML-DSA family of JWS signing algorithms
// specified in RFC 9964 (ML-DSA-44, ML-DSA-65, and ML-DSA-87).
// It expects *mldsa.PrivateKey (or a crypto.Signer with a matching *mldsa.PublicKey)
// for signing and *mldsa.PublicKey for verification.
type SigningMethodMLDSA struct {
	alg    string
	params mldsa.Parameters
}

// Specific instances for ML-DSA parameter sets registered with golang-jwt.
var (
	SigningMethodMLDSA44 = &SigningMethodMLDSA{alg: algMLDSA44, params: mldsa.MLDSA44()}
	SigningMethodMLDSA65 = &SigningMethodMLDSA{alg: algMLDSA65, params: mldsa.MLDSA65()}
	SigningMethodMLDSA87 = &SigningMethodMLDSA{alg: algMLDSA87, params: mldsa.MLDSA87()}
)

func init() {
	jwt.RegisterSigningMethod(SigningMethodMLDSA44.Alg(), func() jwt.SigningMethod {
		return SigningMethodMLDSA44
	})
	jwt.RegisterSigningMethod(SigningMethodMLDSA65.Alg(), func() jwt.SigningMethod {
		return SigningMethodMLDSA65
	})
	jwt.RegisterSigningMethod(SigningMethodMLDSA87.Alg(), func() jwt.SigningMethod {
		return SigningMethodMLDSA87
	})
}

// Alg returns the JWS "alg" header identifier for this signing method.
func (m *SigningMethodMLDSA) Alg() string {
	if m == nil {
		return ""
	}
	return m.alg
}

// Verify verifies a pure ML-DSA signature with an empty context string per RFC 9964.
func (m *SigningMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	if m == nil {
		return jwt.ErrInvalidKeyType
	}

	pk, ok := key.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: ML-DSA verify expects *mldsa.PublicKey", jwt.ErrInvalidKeyType)
	}
	if !isValidMLDSAPublicKey(pk) {
		return jwt.ErrInvalidKey
	}
	if pk.Parameters() != m.params {
		return fmt.Errorf("%w: expected %s public key, got %s", jwt.ErrInvalidKey, m.params, pk.Parameters())
	}
	if len(sig) != m.params.SignatureSize() {
		return ErrMLDSAVerification
	}

	// RFC 9964 Section 3.1 requires pure ML-DSA with an empty context string (opts == nil).
	if err := mldsa.Verify(pk, []byte(signingString), sig, nil); err != nil {
		return ErrMLDSAVerification
	}

	return nil
}

// Sign creates a pure ML-DSA signature with an empty context string per RFC 9964.
func (m *SigningMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	if m == nil {
		return nil, jwt.ErrInvalidKeyType
	}

	if sk, ok := key.(*mldsa.PrivateKey); ok && sk == nil {
		return nil, jwt.ErrInvalidKey
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: ML-DSA sign expects crypto.Signer", jwt.ErrInvalidKeyType)
	}

	pk, ok := signer.Public().(*mldsa.PublicKey)
	if !ok || !isValidMLDSAPublicKey(pk) {
		return nil, jwt.ErrInvalidKey
	}
	if pk.Parameters() != m.params {
		return nil, fmt.Errorf("%w: expected %s private key, got %s", jwt.ErrInvalidKey, m.params, pk.Parameters())
	}

	// Passing crypto.Hash(0) signs the message directly with an empty context string.
	return signer.Sign(rand.Reader, []byte(signingString), crypto.Hash(0))
}

func isValidMLDSAPublicKey(pk *mldsa.PublicKey) bool {
	return pk != nil && !pk.Equal(&zeroMLDSAPublicKey)
}
