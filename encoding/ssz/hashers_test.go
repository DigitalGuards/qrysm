package ssz_test

import (
	"testing"

	"github.com/theQRL/qrysm/crypto/hash"
	"github.com/theQRL/qrysm/encoding/ssz"
	"github.com/theQRL/qrysm/testing/assert"
)

func TestHash(t *testing.T) {
	byteSlice := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}
	hasher := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	expected := [64]byte{201, 159, 149, 198, 210, 184, 237, 90, 6, 89, 70, 224, 230, 164, 247, 106, 46, 123, 189, 95, 228, 216, 202, 146, 43, 127, 21, 55, 219, 241, 77, 178, 65, 69, 64, 63, 115, 106, 104, 157, 21, 165, 197, 231, 45, 39, 66, 190, 232, 84, 32, 229, 79, 120, 19, 67, 145, 37, 39, 63, 17, 45, 19, 58}
	result := hasher.Hash(byteSlice)
	assert.Equal(t, expected, result)
}

func TestCombi(t *testing.T) {
	byteSlice1 := [64]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	byteSlice2 := [64]byte{32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	hasher := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	expected := [64]byte{174, 159, 22, 107, 255, 215, 136, 51, 195, 174, 49, 190, 197, 107, 213, 42, 224, 141, 186, 171, 0, 62, 140, 235, 217, 105, 242, 171, 68, 214, 114, 17, 17, 124, 125, 177, 52, 171, 57, 227, 216, 157, 62, 94, 107, 47, 235, 127, 192, 176, 115, 237, 176, 220, 199, 4, 33, 51, 246, 72, 182, 213, 173, 13}
	result := hasher.Combi(byteSlice1, byteSlice2)
	assert.Equal(t, expected, result)
}

func TestMixIn(t *testing.T) {
	byteSlice := [64]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	intToAdd := uint64(33)
	hasher := ssz.NewHasherFunc(hash.CustomSHA512Hasher())
	expected := [64]byte{154, 247, 77, 198, 210, 166, 44, 49, 168, 220, 7, 86, 89, 237, 24, 138, 224, 130, 57, 220, 76, 39, 80, 218, 67, 113, 196, 207, 2, 246, 11, 186, 13, 177, 20, 124, 134, 7, 122, 8, 190, 1, 240, 200, 66, 201, 103, 76, 239, 253, 197, 105, 251, 20, 68, 171, 132, 102, 186, 160, 154, 146, 241, 164}
	result := hasher.MixIn(byteSlice, intToAdd)
	assert.Equal(t, expected, result)
}
