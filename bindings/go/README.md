# Go bindings

The `bitcoinpqc` Go package wraps the native libbitcoinpqc C library. Its module path is `github.com/cryptoquick/libbitcoinpqc/bindings/go`.

## Build and install the native library

Install a C compiler and CMake, then build and install libbitcoinpqc to a prefix you choose. The prefix must remain available while building and running Go programs that use the package.

```sh
cmake -S /path/to/libbitcoinpqc -B /path/to/libbitcoinpqc/build \
  -DCMAKE_INSTALL_PREFIX="$HOME/.local"
cmake --build /path/to/libbitcoinpqc/build --parallel
cmake --install /path/to/libbitcoinpqc/build
```

Install `pkg-config` as well. Before running Go commands, point pkg-config at the installed package metadata and the dynamic loader at the native library. Substitute your selected prefix for `$HOME/.local`:

```sh
export PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
# Linux:
export LD_LIBRARY_PATH="$HOME/.local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
# macOS (use this instead of LD_LIBRARY_PATH):
export DYLD_LIBRARY_PATH="$HOME/.local/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
```

The Go package requires cgo, a C compiler, CMake-built libbitcoinpqc, `pkg-config`, and Go 1.26 or newer. With the environment configured, run commands from this directory, for example `go test ./...`.

## Key generation, signing, and verification

Key generation requires at least 128 bytes of entropy from a cryptographically secure source selected by the caller. The library does not obtain randomness itself. Signing is deterministic for a given secret key and message.

```go
package main

import (
	"crypto/rand"
	"fmt"

	"github.com/cryptoquick/libbitcoinpqc/bindings/go"
)

func main() {
	entropy := make([]byte, 128)
	if _, err := rand.Read(entropy); err != nil {
		panic(err)
	}
	keys, err := bitcoinpqc.GenerateKeyPair(bitcoinpqc.MLDSA44, entropy)
	if err != nil {
		panic(err)
	}
	defer keys.Destroy()

	message := []byte("hello")
	signature, err := bitcoinpqc.Sign(bitcoinpqc.MLDSA44, keys.SecretKey, message)
	if err != nil {
		panic(err)
	}
	if err := bitcoinpqc.Verify(bitcoinpqc.MLDSA44, keys.PublicKey, message, signature); err != nil {
		panic(err)
	}
	fmt.Println("signature verified")
}
```

`GenerateKeyPair` returns algorithm-sized key slices and `Sign` returns an algorithm-sized signature slice; callers should use the returned slice lengths rather than hard-code buffer sizes. ML-DSA-44 signatures are 2,420 bytes and SLH-DSA-SHA2-128s signatures are 7,856 bytes.

`KeyPair.Destroy` overwrites the Go secret-key slice and releases the key slices. This is best-effort clearing only: Go may copy or move memory, and the runtime or garbage collector can retain other copies. It cannot guarantee erasure of every secret copy.

These signature primitives are a separate effort from BIP 360 (Pay-to-Merkle-Root / P2MR). BIP 360 specifies a Bitcoin output type; it does not define or deploy post-quantum signatures. This package provides primitives and does not implement BIP 360 rules, addresses, or script validation.
