package ssz_test

import (
	"reflect"
	"testing"

	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/crypto/hash/htr"
	"github.com/theQRL/qrysm/encoding/ssz"
	enginev1 "github.com/theQRL/qrysm/proto/engine/v1"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

func TestUint64Root(t *testing.T) {
	uintVal := uint64(1234567890)
	expected := [64]byte{210, 2, 150, 73, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

	result := ssz.Uint64Root(uintVal)
	assert.Equal(t, expected, result)
}

func TestForkRoot(t *testing.T) {
	testFork := qrysmpb.Fork{
		PreviousVersion: []byte{123},
		CurrentVersion:  []byte{124},
		Epoch:           1234567890,
	}
	expected := [64]byte{130, 20, 157, 118, 98, 208, 121, 233, 246, 110, 150, 27, 72, 68, 244, 235, 5, 8, 158, 217, 6, 246, 165, 95, 117, 150, 229, 118, 115, 57, 38, 67, 187, 109, 204, 167, 115, 195, 215, 187, 197, 144, 12, 159, 18, 71, 113, 109, 197, 187, 45, 117, 181, 18, 36, 40, 37, 151, 61, 155, 252, 188, 148, 169}

	result, err := ssz.ForkRoot(&testFork)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestCheckPointRoot(t *testing.T) {
	testCheckpoint := qrysmpb.Checkpoint{
		Epoch: 1234567890,
		Root:  []byte{222},
	}
	expected := [64]byte{130, 176, 68, 165, 91, 155, 4, 78, 170, 156, 29, 140, 103, 51, 141, 235, 6, 200, 134, 211, 141, 229, 169, 249, 44, 253, 189, 111, 28, 121, 141, 233, 226, 215, 220, 165, 153, 68, 10, 137, 108, 247, 45, 186, 202, 46, 138, 98, 22, 182, 14, 182, 175, 115, 75, 57, 215, 230, 21, 50, 166, 226, 96, 12}

	result, err := ssz.CheckpointRoot(&testCheckpoint)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestByteArrayRootWithLimit(t *testing.T) {
	testHistoricalRoots := [][]byte{{123}, {234}}
	expected := [64]byte{97, 78, 202, 18, 158, 226, 19, 65, 170, 125, 143, 12, 66, 42, 14, 184, 104, 109, 234, 166, 66, 120, 123, 220, 82, 68, 85, 81, 57, 212, 58, 215, 4, 129, 177, 59, 100, 255, 146, 49, 55, 194, 149, 35, 17, 220, 141, 114, 160, 51, 6, 121, 153, 169, 110, 94, 13, 191, 128, 88, 137, 206, 160, 29}

	result, err := ssz.ByteArrayRootWithLimit(testHistoricalRoots, 16777216)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestSlashingsRoot(t *testing.T) {
	testSlashingsRoot := []uint64{123, 234}
	expected := [64]byte{123, 0, 0, 0, 0, 0, 0, 0, 234, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

	result, err := ssz.SlashingsRoot(testSlashingsRoot)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestTransactionsRoot(t *testing.T) {
	tests := []struct {
		name    string
		txs     [][]byte
		want    [64]byte
		wantErr bool
	}{
		{
			name: "nil",
			txs:  nil,
			want: [64]byte{95, 192, 148, 0, 8, 197, 250, 109, 230, 216, 255, 202, 161, 58, 178, 87, 250, 59, 168, 89, 120, 15, 84, 23, 234, 82, 61, 250, 118, 199, 114, 145, 199, 163, 116, 54, 85, 21, 37, 4, 247, 207, 209, 223, 155, 143, 20, 248, 178, 142, 72, 138, 171, 4, 242, 149, 193, 148, 15, 73, 13, 97, 91, 51},
		},
		{
			name: "empty",
			txs:  [][]byte{},
			want: [64]byte{95, 192, 148, 0, 8, 197, 250, 109, 230, 216, 255, 202, 161, 58, 178, 87, 250, 59, 168, 89, 120, 15, 84, 23, 234, 82, 61, 250, 118, 199, 114, 145, 199, 163, 116, 54, 85, 21, 37, 4, 247, 207, 209, 223, 155, 143, 20, 248, 178, 142, 72, 138, 171, 4, 242, 149, 193, 148, 15, 73, 13, 97, 91, 51},
		},
		{
			name: "one tx",
			txs:  [][]byte{{1, 2, 3}},
			want: [64]byte{7, 248, 132, 95, 192, 29, 159, 193, 76, 241, 12, 57, 122, 79, 126, 66, 0, 25, 129, 74, 130, 58, 147, 128, 153, 74, 175, 146, 164, 26, 252, 31, 151, 44, 122, 161, 139, 170, 208, 192, 137, 51, 237, 155, 93, 30, 252, 39, 98, 151, 180, 128, 163, 121, 110, 235, 136, 240, 122, 79, 228, 240, 238, 237},
		},
		{
			name: "max txs",
			txs: func() [][]byte {
				var txs [][]byte
				for range fieldparams.MaxTxsPerPayloadLength {
					txs = append(txs, []byte{})
				}
				return txs
			}(),
			want: [64]byte{232, 63, 76, 244, 122, 73, 45, 251, 185, 202, 146, 74, 241, 84, 94, 168, 108, 49, 194, 154, 172, 30, 144, 80, 222, 210, 122, 189, 131, 109, 251, 57, 8, 169, 113, 22, 102, 5, 182, 152, 53, 75, 125, 63, 166, 79, 152, 62, 28, 219, 102, 252, 210, 81, 35, 191, 134, 199, 154, 112, 230, 156, 222, 166},
		},
		{
			name: "exceed max txs",
			txs: func() [][]byte {
				var txs [][]byte
				for range fieldparams.MaxTxsPerPayloadLength + 1 {
					txs = append(txs, []byte{})
				}
				return txs
			}(),
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ssz.TransactionsRoot(tt.txs)
			if (err != nil) != tt.wantErr {
				t.Errorf("TransactionsRoot() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("TransactionsRoot() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPackByChunk_SingleList(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  [][64]byte
	}{
		{
			name:  "nil",
			input: nil,
			want:  [][64]byte{{}},
		},
		{
			name:  "empty",
			input: []byte{},
			want:  [][64]byte{{}},
		},
		{
			name:  "one",
			input: []byte{1},
			want:  [][64]byte{{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		},
		{
			name:  "one, two",
			input: []byte{1, 2},
			want:  [][64]byte{{1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ssz.PackByChunk([][]byte{tt.input})
			require.NoError(t, err)
			require.DeepSSZEqual(t, tt.want, got)
		})
	}
}

func TestWithdrawalRoot(t *testing.T) {
	tests := []struct {
		name  string
		input *enginev1.Withdrawal
		want  [64]byte
	}{
		{
			name:  "nil",
			input: nil,
			want:  [64]byte{0x57, 0x24, 0x75, 0x7a, 0x06, 0xd7, 0xef, 0x02, 0x4e, 0x37, 0x05, 0x19, 0xeb, 0x7b, 0x46, 0x52, 0x14, 0xe6, 0xba, 0xbb, 0xc9, 0xfd, 0x30, 0x24, 0x01, 0xc1, 0xc5, 0x2d, 0xbd, 0x6b, 0x2b, 0x0f, 0xef, 0x9a, 0x7e, 0x77, 0x05, 0x51, 0xdc, 0x84, 0x96, 0x02, 0x66, 0x68, 0x46, 0x4f, 0xa2, 0xc7, 0x1f, 0x17, 0xcc, 0x68, 0x45, 0x1a, 0xef, 0x47, 0x0d, 0x61, 0x63, 0x8f, 0x2b, 0x7c, 0x7b, 0x15},
		},
		{
			name: "empty",
			input: &enginev1.Withdrawal{
				Address: make([]byte, 64),
			},
			want: [64]byte{0x57, 0x24, 0x75, 0x7a, 0x06, 0xd7, 0xef, 0x02, 0x4e, 0x37, 0x05, 0x19, 0xeb, 0x7b, 0x46, 0x52, 0x14, 0xe6, 0xba, 0xbb, 0xc9, 0xfd, 0x30, 0x24, 0x01, 0xc1, 0xc5, 0x2d, 0xbd, 0x6b, 0x2b, 0x0f, 0xef, 0x9a, 0x7e, 0x77, 0x05, 0x51, 0xdc, 0x84, 0x96, 0x02, 0x66, 0x68, 0x46, 0x4f, 0xa2, 0xc7, 0x1f, 0x17, 0xcc, 0x68, 0x45, 0x1a, 0xef, 0x47, 0x0d, 0x61, 0x63, 0x8f, 0x2b, 0x7c, 0x7b, 0x15},
		},
		{
			name: "non-empty",
			input: &enginev1.Withdrawal{
				Index:          123,
				ValidatorIndex: 123123,
				Address: []byte{
					1, 2, 3, 4, 5, 6, 7, 8,
					9, 0, 1, 2, 3, 4, 5, 6,
					7, 8, 9, 0, 1, 2, 3, 4,
					5, 6, 7, 8, 9, 0, 1, 2,
					3, 4, 5, 6, 7, 8, 9, 0,
					1, 2, 3, 4, 5, 6, 7, 8,
					9, 0, 1, 2, 3, 4, 5, 6,
					7, 8, 9, 0, 1, 2, 3, 4,
				},
				Amount: 50,
			},
			want: [64]byte{0x36, 0xf3, 0xbd, 0x5f, 0x50, 0x01, 0x12, 0xbd, 0x4b, 0xcf, 0xd5, 0x51, 0x1b, 0x21, 0x72, 0x7a, 0x4d, 0x0c, 0x7c, 0xa4, 0x4d, 0xff, 0xd8, 0x9d, 0x3d, 0x70, 0x3a, 0xd2, 0x0f, 0xb7, 0xc4, 0xbf, 0xf3, 0xca, 0x0d, 0xd0, 0x49, 0x35, 0x6c, 0xd4, 0xf3, 0xa4, 0xe1, 0x68, 0xad, 0x26, 0xa3, 0x39, 0x95, 0xae, 0x7d, 0xfe, 0x56, 0x56, 0x4a, 0xf2, 0xd4, 0x2b, 0xf8, 0xb9, 0x3a, 0x90, 0x9f, 0xad},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ssz.WithdrawalRoot(tt.input)
			require.NoError(t, err)
			require.DeepSSZEqual(t, tt.want, got)
		})
	}
}

func TestWithrawalSliceRoot(t *testing.T) {
	tests := []struct {
		name  string
		input []*enginev1.Withdrawal
		want  [64]byte
	}{
		{
			name:  "empty",
			input: make([]*enginev1.Withdrawal, 0),
			want:  [64]byte{0xfc, 0x12, 0x49, 0x36, 0xa4, 0x3f, 0xa3, 0x68, 0x63, 0xc4, 0x6c, 0xee, 0xcf, 0x44, 0x42, 0xad, 0x9e, 0x26, 0xb5, 0x3e, 0x71, 0xe8, 0xf1, 0x3f, 0x7e, 0xd9, 0xc0, 0xf0, 0x4e, 0x41, 0x1a, 0x93, 0x52, 0x0f, 0x2a, 0x26, 0xcb, 0xf2, 0xcb, 0xfb, 0x01, 0x37, 0x1b, 0x9b, 0x0c, 0xa4, 0xb9, 0x4d, 0x75, 0x5f, 0x5c, 0x7d, 0x75, 0x94, 0xc5, 0x2b, 0x49, 0xbe, 0xba, 0xef, 0x43, 0xd0, 0x8d, 0xa5},
		},
		{
			name: "non-empty",
			input: []*enginev1.Withdrawal{{
				Index:          123,
				ValidatorIndex: 123123,
				Address: []byte{
					1, 2, 3, 4, 5, 6, 7, 8,
					9, 0, 1, 2, 3, 4, 5, 6,
					7, 8, 9, 0, 1, 2, 3, 4,
					5, 6, 7, 8, 9, 0, 1, 2,
					3, 4, 5, 6, 7, 8, 9, 0,
					1, 2, 3, 4, 5, 6, 7, 8,
					9, 0, 1, 2, 3, 4, 5, 6,
					7, 8, 9, 0, 1, 2, 3, 4,
				},
				Amount: 50,
			},
			},
			want: [64]byte{0xa7, 0x0f, 0xee, 0x7c, 0x67, 0xbd, 0x33, 0x24, 0xbe, 0x78, 0xf3, 0x52, 0xf7, 0x80, 0xc2, 0xda, 0xa8, 0xee, 0xc7, 0x0b, 0x11, 0xc2, 0xec, 0x61, 0x71, 0x8c, 0xe2, 0x0f, 0xb0, 0xbd, 0x79, 0x89, 0xa3, 0x02, 0xfa, 0xf2, 0x88, 0x40, 0xc1, 0xb8, 0x24, 0x3c, 0x06, 0x8f, 0xd8, 0xac, 0xc1, 0x23, 0xd7, 0x6f, 0x0b, 0x31, 0xfc, 0x24, 0xa0, 0x46, 0x0f, 0xfc, 0x02, 0xba, 0x6c, 0xfd, 0x20, 0xde},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ssz.WithdrawalSliceRoot(tt.input, 16)
			require.NoError(t, err)
			require.DeepSSZEqual(t, tt.want, got)
		})
	}
}

func TestSlashingsRoot_RejectsOverLength(t *testing.T) {
	full := make([]uint64, fieldparams.SlashingsLength)
	for i := range full {
		full[i] = uint64(i)
	}
	want, err := ssz.SlashingsRoot(full)
	require.NoError(t, err)
	_, err = ssz.SlashingsRoot(append(append([]uint64{}, full...), 0xdeadbeef))
	assert.ErrorContains(t, "exceeds vector length", err)

	hh := htr.NewHasher()
	idx := hh.Index()
	for _, v := range full {
		htr.AppendUint(hh, v)
	}
	hh.Merkleize(idx)
	got, err := hh.HashRoot()
	require.NoError(t, err)
	assert.Equal(t, got, want)
}
