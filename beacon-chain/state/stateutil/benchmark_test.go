package stateutil_test

import (
	"testing"

	"github.com/theQRL/qrysm/crypto/hash"
	"github.com/theQRL/qrysm/encoding/ssz"
	"github.com/theQRL/qrysm/testing/require"
)

func BenchmarkMerkleize_Buffered(b *testing.B) {
	roots := make([][64]byte, 8192)
	for i := range 8192 {
		roots[0] = [64]byte{byte(i)}
	}

	newMerkleize := func(chunks [][64]byte, count uint64, limit uint64) ([64]byte, error) {
		leafIndexer := func(i uint64) []byte {
			return chunks[i][:]
		}
		return ssz.Merkleize(ssz.NewHasherFunc(hash.CustomSHA512Hasher()), count, limit, leafIndexer), nil
	}

	b.ReportAllocs()
	for b.Loop() {
		_, err := newMerkleize(roots, 8192, 8192)
		require.NoError(b, err)
	}
}
