package htr

import (
	"encoding/hex"
	"sync"
	"testing"

	"github.com/theQRL/qrysm/testing/require"
)

// seq returns n bytes that count up from offset, modulo 251.
func seq(n, offset int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i + offset) % 251)
	}
	return b
}

func chunk(offset int) (c [ChunkSize]byte) {
	copy(c[:], seq(ChunkSize, offset))
	return c
}

func Test_VectorizedSha512(t *testing.T) {
	largeSlice := make([][ChunkSize]byte, 32*minSliceSizeToParallelize)
	secondLargeSlice := make([][ChunkSize]byte, 32*minSliceSizeToParallelize)
	hash1 := make([][ChunkSize]byte, 16*minSliceSizeToParallelize)
	wg := sync.WaitGroup{}
	wg.Go(func() {
		tempHash := VectorizedSha512(largeSlice)
		copy(hash1, tempHash)
	})
	wg.Wait()
	hash2 := VectorizedSha512(secondLargeSlice)
	require.Equal(t, len(hash1), len(hash2))
	for i, r := range hash1 {
		require.Equal(t, r, hash2[i])
	}
	// Every pair of zero chunks hashes to the zero hash of depth one.
	require.Equal(t, ZeroHashes[1], hash2[0])
	require.Equal(t, ZeroHashes[1], hash2[len(hash2)-1])
}

// The expected values of the tests in this package come from an independent
// implementation of the SSZ specification with SHA-512 and 64-byte chunks.
func Test_VectorizedSha512_KnownAnswer(t *testing.T) {
	got := VectorizedSha512([][ChunkSize]byte{chunk(0), chunk(1), chunk(2), chunk(3)})
	require.Equal(t, 2, len(got))
	require.Equal(t, "a2e32a1c5e2ab8dbf580d65a78deba5aabf39c3ae5bcc561c744efd0152245d563d2b2d0e99bb98f040ec34aab33577c916862b7a824c22eee3f27ad80f76445", hex.EncodeToString(got[0][:]))
	require.Equal(t, "b7ae3ff49fb3e48204b11c51da0e20e9b5fad4730a5a4be0fecc597ac392833377bc16a9c521d48cabf549bd7dfcecf8713311fff362e8f5dd85bb477857377f", hex.EncodeToString(got[1][:]))
}

// A long list is split between goroutines. The result must not depend on it.
func Test_VectorizedSha512_ParallelMatchesSerial(t *testing.T) {
	input := make([][ChunkSize]byte, 2*minSliceSizeToParallelize+2)
	for i := range input {
		input[i] = chunk(i)
	}
	want := make([][ChunkSize]byte, len(input)/2)
	hashPairs(want, input)
	require.DeepEqual(t, want, VectorizedSha512(input))
}

func Test_ZeroHashes(t *testing.T) {
	require.Equal(t, [ChunkSize]byte{}, ZeroHashes[0])
	require.Equal(t, "ab942f526272e456ed68a979f50202905ca903a141ed98443567b11ef0bf25a552d639051a01be58558122c58e3de07d749ee59ded36acf0c55cd91924d6ba11", hex.EncodeToString(ZeroHashes[1][:]))
	require.Equal(t, "5724757a06d7ef024e370519eb7b465214e6babbc9fd302401c1c52dbd6b2b0fef9a7e770551dc8496026668464fa2c71f17cc68451aef470d61638f2b7c7b15", hex.EncodeToString(ZeroHashes[2][:]))
	require.Equal(t, "187ca8786f36a156de02184837df46e09760d0a054630bbc5a47455f9f75580a3b076df46d3add044e397ebeafb66d94b06e130ca5a92046c5dbedbdb4ec58b4", hex.EncodeToString(ZeroHashes[40][:]))
}

func Test_Depth(t *testing.T) {
	for v, want := range map[uint64]uint8{0: 0, 1: 0, 2: 1, 3: 2, 4: 2, 5: 3, 8: 3, 9: 4, 1 << 40: 40, 1<<40 + 1: 41, 1<<64 - 1: 64} {
		require.Equal(t, want, Depth(v), "depth of %d", v)
	}
}
