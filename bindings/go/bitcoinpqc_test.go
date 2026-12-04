package bitcoinpqc

import (
	"bytes"
	"errors"
	"testing"
)

func deterministicEntropy() []byte {
	entropy := make([]byte, 128)
	for i := range entropy {
		entropy[i] = byte(i)
	}
	return entropy
}

func TestRoundTrip(t *testing.T) {
	for _, algorithm := range []Algorithm{MLDSA44, SLHDSASHA2128s} {
		t.Run(map[Algorithm]string{MLDSA44: "MLDSA44", SLHDSASHA2128s: "SLHDSASHA2128s"}[algorithm], func(t *testing.T) {
			keys, err := GenerateKeyPair(algorithm, deterministicEntropy())
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			defer keys.Destroy()

			for _, message := range [][]byte{[]byte("round trip"), {}} {
				signature, err := Sign(algorithm, keys.SecretKey, message)
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if err := Verify(algorithm, keys.PublicKey, message, signature); err != nil {
					t.Fatalf("Verify: %v", err)
				}
			}
		})
	}
}

func TestArgumentErrors(t *testing.T) {
	if _, err := GenerateKeyPair(MLDSA44, make([]byte, 127)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("short entropy error = %v, want ErrInvalidArgument", err)
	}
	if _, err := GenerateKeyPair(Algorithm(99), deterministicEntropy()); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("unsupported algorithm error = %v, want ErrInvalidAlgorithm", err)
	}
	if _, err := Sign(Algorithm(99), nil, nil); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("unsupported sign algorithm error = %v, want ErrInvalidAlgorithm", err)
	}
	if err := Verify(Algorithm(99), nil, nil, nil); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("unsupported verify algorithm error = %v, want ErrInvalidAlgorithm", err)
	}
	if _, err := Sign(MLDSA44, []byte{1}, []byte("message")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("bad secret key error = %v, want ErrInvalidKey", err)
	}
	if err := Verify(MLDSA44, []byte{1}, []byte("message"), make([]byte, 2420)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("bad public key error = %v, want ErrInvalidKey", err)
	}
	if err := Verify(MLDSA44, make([]byte, 1312), []byte("message"), []byte{1}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("bad signature size error = %v, want ErrInvalidSignature", err)
	}
}

func TestInvalidSignature(t *testing.T) {
	keys, err := GenerateKeyPair(MLDSA44, deterministicEntropy())
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Destroy()
	signature, err := Sign(MLDSA44, keys.SecretKey, []byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	if err := Verify(MLDSA44, keys.PublicKey, []byte("message"), signature); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("invalid signature error = %v, want ErrInvalidSignature", err)
	}
}

func TestDestroyClearsSecretKey(t *testing.T) {
	keys := KeyPair{PublicKey: []byte{9}, SecretKey: []byte{1, 2, 3}}
	secret := keys.SecretKey
	keys.Destroy()
	if !bytes.Equal(secret, []byte{0, 0, 0}) {
		t.Fatalf("secret key not cleared: %v", secret)
	}
	if keys.SecretKey != nil || keys.PublicKey != nil {
		t.Fatal("Destroy did not release key slices")
	}
}

func TestOpenSSLVectors(t *testing.T) {
	for _, algorithm := range []Algorithm{MLDSA44, SLHDSASHA2128s} {
		for _, item := range vectors(algorithm) {
			t.Run(item.name, func(t *testing.T) {
				err := Verify(algorithm, item.publicKey, item.message, item.signature)
				if item.accept && err != nil {
					t.Fatalf("expected accepted vector, got %v", err)
				}
				if !item.accept && !errors.Is(err, ErrInvalidSignature) {
					t.Fatalf("expected rejected vector, got %v", err)
				}
			})
		}
	}
}
