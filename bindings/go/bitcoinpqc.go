package bitcoinpqc

/*
#cgo pkg-config: bitcoinpqc
#include <stdlib.h>
#include "bridge.h"
#include "vector_adapter.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

// Algorithm identifies a signature scheme supported by libbitcoinpqc.
type Algorithm uint32

const (
	MLDSA44          Algorithm = 1
	SLHDSASHA2128s    Algorithm = 2
)

var (
	ErrInvalidAlgorithm = errors.New("bitcoinpqc: invalid algorithm")
	ErrInvalidArgument  = errors.New("bitcoinpqc: invalid argument")
	ErrInvalidKey       = errors.New("bitcoinpqc: invalid key")
	ErrInvalidSignature = errors.New("bitcoinpqc: invalid signature")
)

// KeyPair contains a public key and its corresponding secret key.
type KeyPair struct {
	PublicKey []byte
	SecretKey []byte
}

// Destroy clears the secret key bytes and releases both slices.
func (k *KeyPair) Destroy() {
	if k == nil {
		return
	}
	for i := range k.SecretKey {
		k.SecretKey[i] = 0
	}
	k.SecretKey = nil
	k.PublicKey = nil
}

func validAlgorithm(algorithm Algorithm) bool {
	return algorithm == MLDSA44 || algorithm == SLHDSASHA2128s
}

func cBuffer(input []byte) unsafe.Pointer {
	if len(input) == 0 {
		return C.malloc(1)
	}
	return C.CBytes(input)
}

func mapError(code C.bitcoin_pqc_error_t) error {
	switch code {
	case C.BITCOIN_PQC_OK:
		return nil
	case C.BITCOIN_PQC_ERROR_BAD_KEY:
		return ErrInvalidKey
	case C.BITCOIN_PQC_ERROR_BAD_SIGNATURE:
		return ErrInvalidSignature
	case C.BITCOIN_PQC_ERROR_BAD_ARG:
		return ErrInvalidArgument
	default:
		return fmt.Errorf("bitcoinpqc: C library error %d", int(code))
	}
}

// GenerateKeyPair creates a deterministic key pair from at least 128 bytes of entropy.
func GenerateKeyPair(algorithm Algorithm, entropy []byte) (KeyPair, error) {
	if !validAlgorithm(algorithm) {
		return KeyPair{}, ErrInvalidAlgorithm
	}
	cEntropy := cBuffer(entropy)
	if cEntropy == nil {
		return KeyPair{}, ErrInvalidArgument
	}
	defer C.bitcoinpqc_go_clear_free(cEntropy, C.size_t(len(entropy)))

	var keypair C.bitcoin_pqc_keypair_t
	result := C.bitcoin_pqc_keygen(
		C.bitcoin_pqc_algorithm_t(algorithm), &keypair,
		(*C.uint8_t)(cEntropy), C.size_t(len(entropy)),
	)
	if err := mapError(result); err != nil {
		return KeyPair{}, err
	}
	defer C.bitcoin_pqc_keypair_free(&keypair)

	publicKey := C.GoBytes(keypair.public_key, C.int(keypair.public_key_size))
	secretKey := C.GoBytes(keypair.secret_key, C.int(keypair.secret_key_size))
	return KeyPair{PublicKey: publicKey, SecretKey: secretKey}, nil
}

// Sign signs message with secretKey using algorithm.
func Sign(algorithm Algorithm, secretKey, message []byte) ([]byte, error) {
	if !validAlgorithm(algorithm) {
		return nil, ErrInvalidAlgorithm
	}
	cSecretKey := cBuffer(secretKey)
	if cSecretKey == nil {
		return nil, ErrInvalidArgument
	}
	defer C.bitcoinpqc_go_clear_free(cSecretKey, C.size_t(len(secretKey)))

	cMessage := cBuffer(message)
	if cMessage == nil {
		return nil, ErrInvalidArgument
	}
	defer C.free(cMessage)

	var signature C.bitcoin_pqc_signature_t
	result := C.bitcoin_pqc_sign(
		C.bitcoin_pqc_algorithm_t(algorithm),
		(*C.uint8_t)(cSecretKey), C.size_t(len(secretKey)),
		(*C.uint8_t)(cMessage), C.size_t(len(message)), &signature,
	)
	if err := mapError(result); err != nil {
		return nil, err
	}
	defer C.bitcoin_pqc_signature_free(&signature)
	return C.GoBytes(unsafe.Pointer(signature.signature), C.int(signature.signature_size)), nil
}

// Verify checks signature against publicKey and message.
func Verify(algorithm Algorithm, publicKey, message, signature []byte) error {
	if !validAlgorithm(algorithm) {
		return ErrInvalidAlgorithm
	}
	cPublicKey := cBuffer(publicKey)
	if cPublicKey == nil {
		return ErrInvalidArgument
	}
	defer C.free(cPublicKey)

	cMessage := cBuffer(message)
	if cMessage == nil {
		return ErrInvalidArgument
	}
	defer C.free(cMessage)

	cSignature := cBuffer(signature)
	if cSignature == nil {
		return ErrInvalidArgument
	}
	defer C.free(cSignature)

	result := C.bitcoin_pqc_verify(
		C.bitcoin_pqc_algorithm_t(algorithm),
		(*C.uint8_t)(cPublicKey), C.size_t(len(publicKey)),
		(*C.uint8_t)(cMessage), C.size_t(len(message)),
		(*C.uint8_t)(cSignature), C.size_t(len(signature)),
	)
	return mapError(result)
}

type vector struct {
	name      string
	accept    bool
	publicKey []byte
	message   []byte
	signature []byte
}

func vectors(algorithm Algorithm) []vector {
	count := C.bitcoinpqc_go_vector_count(C.uint32_t(algorithm))
	result := make([]vector, 0, int(count))
	for i := C.size_t(0); i < count; i++ {
		var item C.bitcoinpqc_go_vector_t
		if C.bitcoinpqc_go_vector_get(C.uint32_t(algorithm), i, &item) == 0 {
			continue
		}
		result = append(result, vector{
			name:      C.GoString(item.name),
			accept:    item.accept != 0,
			publicKey: C.GoBytes(unsafe.Pointer(item.public_key), C.int(item.public_key_len)),
			message:   C.GoBytes(unsafe.Pointer(item.message), C.int(item.message_len)),
			signature: C.GoBytes(unsafe.Pointer(item.signature), C.int(item.signature_len)),
		})
	}
	return result
}
