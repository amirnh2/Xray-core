package aead

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"github.com/xtls/xray-core/common"
)

// decodeReference is the previous implementation of AuthIDDecoder.Decode, kept verbatim
// so the direct-read version can be checked against it.
func decodeReference(aidd *AuthIDDecoder, data [16]byte) (int64, uint32, int32, []byte) {
	aidd.s.Decrypt(data[:], data[:])
	var t int64
	var zero uint32
	var rand int32
	reader := bytes.NewReader(data[:])
	common.Must(binary.Read(reader, binary.BigEndian, &t))
	common.Must(binary.Read(reader, binary.BigEndian, &rand))
	common.Must(binary.Read(reader, binary.BigEndian, &zero))
	return t, zero, rand, data[:]
}

func TestDecodeMatchesReference(t *testing.T) {
	for k := 0; k < 64; k++ {
		var key [16]byte
		common.Must2(rand.Read(key[:]))
		dec := NewAuthIDDecoder(key[:])
		for i := 0; i < 4096; i++ {
			var in [16]byte
			if i%2 == 0 {
				common.Must2(rand.Read(in[:])) // arbitrary bytes: what a wrong user's key sees
			} else {
				in = CreateAuthID(key[:], int64(i)*1000003-5) // a genuine AuthID, incl. negative time
			}
			t1, z1, r1, d1 := decodeReference(dec, in)
			t2, z2, r2, d2 := dec.Decode(in)
			if t1 != t2 || z1 != z2 || r1 != r2 || !bytes.Equal(d1, d2) {
				t.Fatalf("mismatch for input %x: ref=(%d,%d,%d,%x) new=(%d,%d,%d,%x)", in, t1, z1, r1, d1, t2, z2, r2, d2)
			}
		}
	}
}

func BenchmarkDecode(b *testing.B) {
	var key, in [16]byte
	common.Must2(rand.Read(key[:]))
	common.Must2(rand.Read(in[:]))
	dec := NewAuthIDDecoder(key[:])
	b.Run("new", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			dec.Decode(in)
		}
	})
	b.Run("reference", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			decodeReference(dec, in)
		}
	})
}
