package des

import (
	std "crypto/des"
	"testing"

	"github.com/ItakawaM/go-aes-des/pkg/block"
)

type implementation struct {
	name string
	new  func(key []byte) (block.Cipher, error)
}

var implementations = []implementation{
	{"crypto", func(key []byte) (block.Cipher, error) { return std.NewCipher(key) }},
	{"custom", func(key []byte) (block.Cipher, error) { return NewDES(key) }},
}

var (
	benchKey   = []byte{0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1}
	benchBlock = []byte{0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05}
)

func BenchmarkNewDES(b *testing.B) {
	for _, im := range implementations {
		b.Run("implementation="+im.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := im.new(benchKey); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// before precomputed lookup:
// BenchmarkCustomDESEncrypt-8       559311              2045 ns/op               0 B/op          0 allocs/op
// after precomputed lookup:
// BenchmarkCustomDESEncrypt-8      1000000              1160 ns/op               0 B/op          0 allocs/op
// after feature/des-optimizations:
// BenchmarkCustomDESEncrypt-8     11139744               136.1 ns/op             0 B/op          0 allocs/op
func BenchmarkEncrypt(b *testing.B) {
	for _, im := range implementations {
		b.Run("implementation="+im.name, func(b *testing.B) {
			c, err := im.new(benchKey)
			if err != nil {
				b.Fatal(err)
			}
			dst := make([]byte, BlockSize)

			b.SetBytes(BlockSize)
			b.ReportAllocs()
			for b.Loop() {
				c.Encrypt(dst, benchBlock)
			}
		})
	}
}

// before precomputed lookup:
// BenchmarkCustomDESDecrypt-8       576188              2038 ns/op               0 B/op          0 allocs/op
// after precomputed lookup:
// BenchmarkCustomDESDecrypt-8       995337              1168 ns/op               0 B/op          0 allocs/op
// after feature/des-optimizations:
// BenchmarkCustomDESDecrypt-8     10998619               111.5 ns/op             0 B/op          0 allocs/op
func BenchmarkDecrypt(b *testing.B) {
	for _, im := range implementations {
		b.Run("implementation="+im.name, func(b *testing.B) {
			c, err := im.new(benchKey)
			if err != nil {
				b.Fatal(err)
			}
			dst := make([]byte, BlockSize)

			b.SetBytes(BlockSize)
			b.ReportAllocs()
			for b.Loop() {
				c.Decrypt(dst, benchBlock)
			}
		})
	}
}

// before precomputed lookup:
// BenchmarkFeistelNetwork-8         617511              1879 ns/op               0 B/op          0 allocs/op
// after precomputed lookup:
// BenchmarkFeistelNetwork-8        1203723               996.3 ns/op             0 B/op          0 allocs/op
// after feature/des-optimizations:
// BenchmarkFeistelNetwork-8       15255296                80.45 ns/op            0 B/op          0 allocs/op
func BenchmarkFeistelNetwork(b *testing.B) {
	d, err := NewDES(benchKey)
	if err != nil {
		b.Fatal(err)
	}

	des, ok := d.(*des)
	if !ok {
		b.Fatal("NewDES() did not return a des")
	}

	in := uint64(0) << 32
	subkey := uint64(0) << 48

	b.ReportAllocs()
	for b.Loop() {
		for range 16 {
			_ = des.feistelNetwork(in, subkey)
		}
	}
}
