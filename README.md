# go-aes-des

[![Release](https://img.shields.io/github/v/release/ItakawaM/go-aes-des?style=for-the-badge)](https://github.com/ItakawaM/go-aes-des/releases/latest)
[![Build](https://img.shields.io/github/actions/workflow/status/ItakawaM/go-aes-des/ci.yml?style=for-the-badge&branch=main)](https://github.com/ItakawaM/go-aes-des/actions)
[![Go Version](https://img.shields.io/github/go-mod/go-version/ItakawaM/go-aes-des?style=for-the-badge)](go.mod)
[![Go Reference](https://img.shields.io/badge/go.dev-reference-blue?style=for-the-badge)](https://pkg.go.dev/github.com/ItakawaM/go-aes-des)
[![Codecov](https://img.shields.io/codecov/c/github/ItakawaM/go-aes-des/main.svg?style=for-the-badge)](https://codecov.io/gh/ItakawaM/go-aes-des)
[![License](https://img.shields.io/github/license/ItakawaM/go-aes-des?style=for-the-badge)](LICENSE)
[![Powered By: GoReleaser](https://img.shields.io/badge/powered%20by-goreleaser-green.svg?style=for-the-badge)](https://github.com/goreleaser)

<p align="center"><img src="README/logo.svg" alt="go-aes-des Logo"></p>

## About

A from-scratch Go implementation of the AES (FIPS 197) and DES (FIPS 46-3) block ciphers, with ECB, CBC, CTR and GCM modes and PKCS#7 / ANSI X.923 padding, tested against NIST known-answer vectors.

> [!CAUTION]
> This is an educational implementation that has not been audited. Do **NOT** use it in any real software.

## Packages

| Package         | Description                       |
| --------------- | --------------------------------- |
| `pkg/block`     | Block cipher interface            |
| `pkg/block/aes` | AES-128, AES-192, AES-256         |
| `pkg/block/des` | DES                               |
| `pkg/mode`      | ECB, CBC and CTR modes            |
| `pkg/aead`      | AEAD sealer and opener interfaces |
| `pkg/aead/gcm`  | GCM                               |
| `pkg/padding`   | PKCS#7 and ANSI X.923 padding     |
| `pkg/rando`     | Random bytes and IV helper        |

## Contributing

Issues and pull requests are welcome. Please open an issue before starting larger changes.

## Installation

```bash
go get github.com/ItakawaM/go-aes-des@latest
```

**Requires**: Go 1.27.3+

## Usage Example

```go
package main

import (
	"fmt"

	"github.com/ItakawaM/go-aes-des/pkg/block/aes"
	"github.com/ItakawaM/go-aes-des/pkg/mode"
	"github.com/ItakawaM/go-aes-des/pkg/padding"
	"github.com/ItakawaM/go-aes-des/pkg/rando"
)

func main() {
	// Alice and Bob share a secret 256-bit key:
	key := rando.RandomBytes(32)

	cipher, err := aes.NewAES(key)
	if err != nil {
		panic(err)
	}

	// Alice pads her message to a multiple of the block size:
	pkcs7 := padding.NewPKCS7()
	plaintext := pkcs7.PadFunc([]byte("Hello, World!"), cipher.BlockSize())

	// Alice encrypts it with a random IV and sends the IV and ciphertext to Bob:
	iv := rando.RandomBytes(16)
	ciphertext := make([]byte, len(plaintext))
	if err := mode.NewCBCEncrypter(cipher, iv).Crypt(ciphertext, plaintext); err != nil {
		panic(err)
	}

	// Bob decrypts the ciphertext with the same key and IV:
	decrypted := make([]byte, len(ciphertext))
	if err := mode.NewCBCDecrypter(cipher, iv).Crypt(decrypted, ciphertext); err != nil {
		panic(err)
	}

	// Bob removes the padding to recover Alice's message:
	decrypted, err = pkcs7.UnpadFunc(decrypted, cipher.BlockSize())
	if err != nil {
		panic(err)
	}

	fmt.Println(string(decrypted))
}
```

## License

[MIT](LICENSE)

The logo's gopher is adapted from the Go gopher by [Renee French](https://reneefrench.blogspot.com/), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
