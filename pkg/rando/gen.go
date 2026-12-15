// Package rando defines wrapped crypto/rand and IV utilities.
package rando

import (
	"crypto/rand"
)

// RandomBytes generates n random bytes.
// n must be non-negative.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return b
}
