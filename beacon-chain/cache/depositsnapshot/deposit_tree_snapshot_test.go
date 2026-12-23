package depositsnapshot

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/theQRL/qrysm/testing/require"
)

func TestDepositTreeSnapshot_CalculateRoot(t *testing.T) {
	tests := []struct {
		name         string
		finalized    int
		depositCount uint64
		want         [64]byte
	}{
		{
			name:         "empty",
			finalized:    0,
			depositCount: 0,
			want:         [64]byte{248, 111, 62, 200, 188, 186, 231, 49, 57, 194, 130, 98, 237, 222, 190, 223, 242, 18, 76, 185, 75, 182, 209, 41, 234, 44, 200, 163, 229, 178, 136, 9, 43, 47, 14, 226, 117, 158, 127, 44, 232, 120, 84, 113, 74, 83, 22, 75, 76, 37, 125, 90, 139, 238, 96, 189, 150, 85, 61, 60, 19, 227, 135, 50},
		},
		{
			name:         "1 Finalized",
			finalized:    1,
			depositCount: 2,
			want:         [64]byte{108, 136, 57, 80, 217, 120, 166, 43, 111, 129, 61, 8, 129, 180, 85, 118, 104, 109, 239, 209, 126, 53, 150, 99, 7, 131, 42, 187, 27, 196, 118, 89, 190, 54, 71, 97, 12, 204, 233, 248, 14, 100, 203, 214, 8, 43, 197, 233, 54, 211, 73, 167, 33, 176, 186, 105, 247, 111, 88, 132, 72, 70, 178, 68},
		},
		{
			name:         "many finalised",
			finalized:    6,
			depositCount: 20,
			want:         [64]byte{198, 35, 240, 191, 134, 75, 48, 147, 31, 217, 236, 196, 126, 119, 200, 29, 68, 85, 158, 229, 100, 77, 56, 130, 176, 162, 246, 252, 242, 133, 149, 24, 122, 238, 38, 76, 192, 21, 35, 210, 86, 180, 34, 145, 9, 56, 163, 200, 141, 96, 98, 246, 130, 177, 239, 69, 205, 58, 237, 137, 167, 95, 29, 92},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var finalized [][64]byte
			for i := 0; i < tt.finalized; i++ {
				finalized = append(finalized, hexString(t, fmt.Sprintf("%0128d", i)))
			}
			ds := &DepositTreeSnapshot{
				finalized:    finalized,
				depositCount: tt.depositCount,
			}
			root, err := ds.CalculateRoot()
			require.NoError(t, err)
			if got := root; !reflect.DeepEqual(got, tt.want) {
				require.DeepEqual(t, tt.want, got)
			}
		})
	}
}
