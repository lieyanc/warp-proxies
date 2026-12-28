package warp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/curve25519"
)

type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

type ECKeyPair struct {
	PrivateKeyBase64 string // base64-encoded ASN.1 DER EC private key
	PublicKeyBase64  string // base64-encoded PKIX SPKI public key
	PublicKeyDER     []byte
}

func GenerateKeyPair() (KeyPair, error) {
	var privateKey [32]byte
	if _, err := rand.Read(privateKey[:]); err != nil {
		return KeyPair{}, err
	}
	// clamp private key per WireGuard spec
	privateKey[0] &= 248
	privateKey[31] &= 127
	privateKey[31] |= 64

	publicKey, err := curve25519.X25519(privateKey[:], curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, err
	}

	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(privateKey[:]),
		PublicKey:  base64.StdEncoding.EncodeToString(publicKey),
	}, nil
}

// GenerateECKeyPair generates an ECDSA P-256 (secp256r1) key pair for Cloudflare WARP MASQUE.
func GenerateECKeyPair() (ECKeyPair, error) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ECKeyPair{}, fmt.Errorf("generate P-256 key: %w", err)
	}

	privDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return ECKeyPair{}, fmt.Errorf("marshal EC private key: %w", err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return ECKeyPair{}, fmt.Errorf("marshal PKIX public key: %w", err)
	}

	return ECKeyPair{
		PrivateKeyBase64: base64.StdEncoding.EncodeToString(privDER),
		PublicKeyBase64:  base64.StdEncoding.EncodeToString(pubDER),
		PublicKeyDER:     pubDER,
	}, nil
}

// ParseECPrivateKey parses a base64-encoded ASN.1 DER (or PKCS8) ECDSA private key.
func ParseECPrivateKey(b64 string) (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode EC private key: %w", err)
	}
	if privKey, err := x509.ParseECPrivateKey(der); err == nil {
		return privKey, nil
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse EC private key: %w", err)
	}
	privKey, ok := keyAny.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not ECDSA")
	}
	return privKey, nil
}

// ParseECPublicKey parses a PEM-encoded (or raw base64 PKIX) ECDSA public key.
func ParseECPublicKey(encoded string) (*ecdsa.PublicKey, error) {
	var der []byte
	if block, _ := pem.Decode([]byte(encoded)); block != nil {
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode EC public key: %w", err)
		}
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	ecPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not ECDSA")
	}
	return ecPub, nil
}

// GenerateSelfSignedCert creates a short-lived self-signed X.509 certificate for MASQUE mTLS auth.
func GenerateSelfSignedCert(privKey *ecdsa.PrivateKey) ([][]byte, error) {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, &x509.Certificate{}, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, fmt.Errorf("create self-signed cert: %w", err)
	}
	return [][]byte{certDER}, nil
}

func generateRandomSerial() (string, error) {
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return "", err
	}
	return hex.EncodeToString(serial), nil
}
