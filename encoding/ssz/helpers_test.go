package ssz_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/theQRL/go-bitfield"
	"github.com/theQRL/qrysm/encoding/ssz"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

const merkleizingListLimitError = "merkleizing list that is too large, over limit"

func TestBitlistRoot(t *testing.T) {
	capacity := uint64(10)
	bfield := bitfield.NewBitlist(capacity)
	expected := [64]byte{88, 155, 192, 38, 239, 52, 171, 185, 66, 114, 232, 83, 92, 138, 253, 196, 105, 22, 193, 119, 250, 120, 48, 163, 110, 1, 127, 221, 99, 44, 28, 21, 82, 46, 75, 11, 11, 103, 178, 129, 238, 18, 207, 166, 169, 0, 122, 223, 191, 243, 115, 188, 90, 170, 135, 210, 29, 118, 137, 196, 246, 222, 192, 56}

	result, err := ssz.BitlistRoot(bfield, capacity)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestBitlistRoot_ExactCapacity(t *testing.T) {
	for _, capacity := range []uint64{0, 1, 32, 255, 256, 257, 511, 512, 513} {
		t.Run(fmt.Sprint(capacity), func(t *testing.T) {
			_, err := ssz.BitlistRoot(bitfield.NewBitlist(capacity), capacity)
			require.NoError(t, err)
			_, err = ssz.BitlistRoot(bitfield.NewBitlist(capacity+1), capacity)
			assert.ErrorContains(t, "bitlist exceeds maximum capacity", err)
		})
	}
}

func TestBitwiseMerkleizeOverLimit(t *testing.T) {
	chunks := [][64]byte{
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
		{11, 12, 13, 14, 15, 16, 17, 18, 19, 20},
	}
	count := uint64(2)
	limit := uint64(1)

	_, err := ssz.BitwiseMerkleize(chunks, count, limit)
	assert.ErrorContains(t, merkleizingListLimitError, err)
}

func TestBitwiseMerkleizeArrays(t *testing.T) {
	chunks := [][64]byte{
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
		{33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 62, 62, 63, 64},
	}
	count := uint64(2)
	limit := uint64(2)
	expected := [64]byte{216, 33, 140, 234, 172, 94, 111, 254, 196, 56, 27, 171, 237, 249, 222, 115, 154, 158, 22, 157, 83, 205, 131, 229, 177, 244, 163, 184, 95, 242, 149, 239, 94, 117, 76, 84, 229, 248, 185, 133, 142, 50, 95, 16, 155, 188, 205, 156, 25, 30, 42, 72, 186, 142, 192, 63, 36, 127, 227, 90, 234, 228, 62, 22}

	result, err := ssz.BitwiseMerkleize(chunks, count, limit)
	require.NoError(t, err)
	assert.Equal(t, expected, result)

	chunks = [][64]byte{
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
		{11, 12, 13, 14, 15, 16, 17, 18, 19, 20},
	}
	count = uint64(2)
	limit = uint64(2)
	expected = [64]byte{170, 32, 230, 199, 193, 250, 73, 108, 107, 112, 167, 83, 90, 28, 190, 223, 157, 243, 219, 192, 133, 231, 215, 31, 226, 211, 248, 1, 187, 128, 110, 170, 198, 166, 84, 109, 63, 118, 150, 16, 141, 4, 146, 232, 169, 51, 65, 134, 208, 39, 142, 7, 107, 200, 152, 230, 166, 225, 68, 167, 217, 80, 237, 97}

	result, err = ssz.BitwiseMerkleize(chunks, count, limit)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestBitwiseMerkleizeArraysOverLimit(t *testing.T) {
	chunks := [][64]byte{
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
		{33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 62, 62, 63, 64},
	}
	count := uint64(2)
	limit := uint64(1)

	_, err := ssz.BitwiseMerkleize(chunks, count, limit)
	assert.ErrorContains(t, merkleizingListLimitError, err)
}

func TestPackByChunk(t *testing.T) {
	byteSlice2D := [][]byte{
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60},
		{1, 1, 2, 3, 5, 8, 13, 21, 34},
	}
	expected := [][64]byte{{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 1, 1, 2, 3},
		{5, 8, 13, 21, 34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}

	result, err := ssz.PackByChunk(byteSlice2D)
	require.NoError(t, err)
	assert.Equal(t, len(expected), len(result))
	for i, v := range expected {
		assert.DeepEqual(t, v, result[i])
	}
}

func TestPackByChunk_MixedSizes(t *testing.T) {
	for _, sizes := range [][]int{{64, 65}, {64, 1, 63}, {64, 0, 64}, {64, 64}} {
		t.Run(fmt.Sprint(sizes), func(t *testing.T) {
			items := make([][]byte, len(sizes))
			var flat []byte
			for i, size := range sizes {
				items[i] = bytes.Repeat([]byte{byte(i + 1)}, size)
				flat = append(flat, items[i]...)
			}
			chunks, err := ssz.PackByChunk(items)
			require.NoError(t, err)
			require.Equal(t, (len(flat)+63)/64, len(chunks))
			var packed []byte
			for _, chunk := range chunks {
				packed = append(packed, chunk[:]...)
			}
			assert.DeepEqual(t, flat, packed[:len(flat)])
			assert.DeepEqual(t, make([]byte, len(packed)-len(flat)), packed[len(flat):])
		})
	}
}

func TestMixInLength(t *testing.T) {
	byteSlice := [64]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	length := []byte{1, 2, 3}
	expected := [64]byte{224, 1, 95, 202, 59, 192, 235, 247, 253, 22, 27, 99, 127, 134, 143, 111, 132, 174, 178, 88, 55, 34, 154, 133, 126, 106, 93, 232, 171, 27, 212, 68, 238, 133, 26, 237, 71, 40, 51, 180, 215, 200, 80, 252, 168, 6, 113, 161, 53, 64, 217, 64, 144, 104, 66, 224, 1, 134, 120, 164, 239, 202, 67, 251}
	result := ssz.MixInLength(byteSlice, length)
	assert.Equal(t, expected, result)
}

func TestBitlistRoot_RejectsMalformed(t *testing.T) {
	cases := map[string]bitfield.Bitlist{
		"typed nil":           nil,
		"empty":               {},
		"zero final byte":     {0xff, 0x00},
		"oversized zero tail": {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00},
	}
	for name, bl := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ssz.BitlistRoot(bl, 32)
			assert.ErrorContains(t, "bitlist has no length bit", err)
		})
	}
	_, err := ssz.BitlistRoot(nil, 32)
	assert.ErrorContains(t, "bitlist is nil", err)
	_, err = ssz.BitlistRoot(bitfield.NewBitlist(0), 32)
	require.NoError(t, err)

	// Pointers satisfy the interface too and must get the same validation.
	_, err = ssz.BitlistRoot((*bitfield.Bitlist)(nil), 32)
	assert.ErrorContains(t, "bitlist is nil", err)
	_, err = ssz.BitlistRoot(&bitfield.Bitlist{0xff, 0x00}, 32)
	assert.ErrorContains(t, "bitlist has no length bit", err)
	_, err = ssz.BitlistRoot(&bitfield.Bitlist{}, 32)
	assert.ErrorContains(t, "bitlist has no length bit", err)
	valid := bitfield.NewBitlist(5)
	valid.SetBitAt(2, true)
	wantRoot, err := ssz.BitlistRoot(valid, 32)
	require.NoError(t, err)
	gotRoot, err := ssz.BitlistRoot(&valid, 32)
	require.NoError(t, err)
	assert.Equal(t, wantRoot, gotRoot)
}

func TestBitwiseMerkleize_RejectsCountMismatch(t *testing.T) {
	chunks := make([][64]byte, 5)
	for i := range chunks {
		chunks[i][0] = byte(i + 1)
	}
	_, err := ssz.BitwiseMerkleize(chunks, 3, 8)
	assert.ErrorContains(t, "does not match", err)
	_, err = ssz.BitwiseMerkleize(chunks, 4, 4)
	assert.ErrorContains(t, "does not match", err)
	_, err = ssz.BitwiseMerkleize(chunks, 5, 8)
	require.NoError(t, err)
}
