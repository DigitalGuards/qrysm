package ssz_test

import (
	"crypto/sha512"
	"fmt"
	"testing"

	"github.com/theQRL/qrysm/crypto/hash"
	"github.com/theQRL/qrysm/encoding/ssz"
	"github.com/theQRL/qrysm/testing/assert"
)

func TestGetDepth(t *testing.T) {
	trieSize := uint64(896745231)
	expected := uint8(30)

	result := ssz.Depth(trieSize)
	assert.Equal(t, expected, result)
}

func TestMerkleizeCountGreaterThanLimit(t *testing.T) {
	hashFn := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	count := uint64(2)
	limit := uint64(1)
	chunks := [][]byte{{}}
	leafIndexer := func(i uint64) []byte {
		return chunks[i]
	}
	// Error if no panic
	defer func() {
		if r := recover(); r == nil {
			t.Errorf("The code did not panic.")
		}
	}()
	ssz.Merkleize(hashFn, count, limit, leafIndexer)
}

func TestMerkleizeLimitAndCountAreZero(t *testing.T) {
	hashFn := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	count := uint64(0)
	limit := uint64(0)
	chunks := [][]byte{{}}
	leafIndexer := func(i uint64) []byte {
		return chunks[i]
	}
	var expected [64]byte
	result := ssz.Merkleize(hashFn, count, limit, leafIndexer)
	assert.Equal(t, expected, result)
}

func TestMerkleizeNormalPath(t *testing.T) {
	hashFn := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	count := uint64(2)
	limit := uint64(3)
	chunks := [][]byte{{1, 2, 3, 4}, {5, 6, 7, 8}, {9, 10, 11, 12}}
	leafIndexer := func(i uint64) []byte {
		return chunks[i]
	}
	expected := [64]byte{56, 210, 52, 191, 214, 179, 252, 90, 134, 115, 127, 197, 31, 153, 42, 179, 145, 205, 151, 133, 145, 186, 205, 39, 187, 99, 43, 172, 151, 68, 25, 107, 29, 2, 21, 78, 54, 236, 74, 172, 32, 93, 164, 157, 59, 251, 148, 68, 12, 66, 57, 207, 215, 34, 198, 174, 20, 173, 34, 78, 224, 245, 128, 32}
	result := ssz.Merkleize(hashFn, count, limit, leafIndexer)
	assert.Equal(t, expected, result)
}

func TestConstructProofCountGreaterThanLimit(t *testing.T) {
	hashFn := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	count := uint64(2)
	limit := uint64(1)
	chunks := [][]byte{{}}
	leafIndexer := func(i uint64) []byte {
		return chunks[i]
	}
	index := uint64(0)
	defer func() {
		if r := recover(); r == nil {
			t.Errorf("The code did not panic.")
		}
	}()
	ssz.ConstructProof(hashFn, count, limit, leafIndexer, index)
}

func TestConstructProofIndexGreaterThanEqualToLimit(t *testing.T) {
	hashFn := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	count := uint64(1)
	limit := uint64(1)
	chunks := [][]byte{{}}
	leafIndexer := func(i uint64) []byte {
		return chunks[i]
	}
	index := uint64(1)
	defer func() {
		if r := recover(); r == nil {
			t.Errorf("The code did not panic.")
		}
	}()
	ssz.ConstructProof(hashFn, count, limit, leafIndexer, index)
}

func TestConstructProofNormalPath(t *testing.T) {
	hashFn := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	count := uint64(2)
	limit := uint64(3)
	chunks := [][]byte{{1, 2, 3, 4}, {5, 6, 7, 8}, {9, 10, 11, 12}}
	leafIndexer := func(i uint64) []byte {
		return chunks[i]
	}
	index := uint64(1)
	expected := [][64]byte{
		{1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{171, 148, 47, 82, 98, 114, 228, 86, 237, 104, 169, 121, 245, 2, 2, 144, 92, 169, 3, 161, 65, 237, 152, 68, 53, 103, 177, 30, 240, 191, 37, 165, 82, 214, 57, 5, 26, 1, 190, 88, 85, 129, 34, 197, 142, 61, 224, 125, 116, 158, 229, 157, 237, 54, 172, 240, 197, 92, 217, 25, 36, 214, 186, 17},
	}
	result := ssz.ConstructProof(hashFn, count, limit, leafIndexer, index)
	assert.Equal(t, len(expected), len(result))
	for i, v := range expected {
		assert.DeepEqual(t, result[i], v)
	}
}

func TestDepthOfOne(t *testing.T) {
	assert.Equal(t, uint8(0), ssz.Depth(1))
}

func TestMerkleizeAndProof_LeafLengths(t *testing.T) {
	pair := func(a, b [64]byte) [64]byte {
		var input [128]byte
		copy(input[:64], a[:])
		copy(input[64:], b[:])
		return sha512.Sum512(input[:])
	}
	for _, lengths := range []struct {
		name  string
		sizes []int
	}{
		{"full", []int{64}},
		{"short", []int{4}},
		{"mixed", []int{64, 0, 1, 63, 4, 64, 17, 8}},
	} {
		for _, limit := range []int{1, 2, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 65} {
			for count := 0; count <= limit; count++ {
				t.Run(fmt.Sprintf("%s/limit=%d/count=%d", lengths.name, limit, count), func(t *testing.T) {
					leaves := make([][]byte, count)
					width := 1
					for width < limit {
						width *= 2
					}
					layer := make([][64]byte, width)
					for i := range leaves {
						leaves[i] = make([]byte, lengths.sizes[i%len(lengths.sizes)])
						for j := range leaves[i] {
							leaves[i][j] = byte(i + j + 1)
						}
						copy(layer[i][:], leaves[i])
					}
					// Build the expected tree independently, with explicit zero padding.
					for len(layer) > 1 {
						next := make([][64]byte, len(layer)/2)
						for i := range next {
							next[i] = pair(layer[2*i], layer[2*i+1])
						}
						layer = next
					}
					want := layer[0]
					hasher := ssz.NewHasherFunc(sha512.Sum512)
					leaf := func(i uint64) []byte { return leaves[i] }
					got := ssz.Merkleize(hasher, uint64(count), uint64(limit), leaf)
					assert.Equal(t, want, got, "merkle root differs")
					for index := 0; index < limit; index++ {
						var root [64]byte
						if index < count {
							copy(root[:], leaves[index])
						}
						proof := ssz.ConstructProof(hasher, uint64(count), uint64(limit), leaf, uint64(index))
						for depth, sibling := range proof {
							if (index>>depth)&1 == 0 {
								root = pair(root, sibling)
							} else {
								root = pair(sibling, root)
							}
						}
						if root != want {
							t.Errorf("proof for index %d does not reconstruct the root", index)
						}
					}
				})
			}
		}
	}
}

func TestMerkleizeVector_DoesNotWriteIntoCallerArray(t *testing.T) {
	leaves := make([][64]byte, 4)
	for i := range leaves {
		leaves[i][0] = byte(i + 1)
	}
	fourth := leaves[3]
	got := ssz.MerkleizeVector(leaves[:3], 4)
	assert.Equal(t, fourth, leaves[3], "padding must not overwrite the caller's spare capacity")
	padded := make([][64]byte, 4)
	copy(padded, leaves[:3])
	assert.Equal(t, ssz.MerkleizeVector(padded, 4), got)
}
