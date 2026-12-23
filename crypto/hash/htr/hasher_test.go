package htr

import (
	"encoding/hex"
	"testing"

	"github.com/theQRL/qrysm/testing/require"
)

func rootHex(t *testing.T, h *Hasher) string {
	root, err := h.HashRoot()
	require.NoError(t, err)
	return hex.EncodeToString(root[:])
}

// container hashes an object with one field of every kind that sszgen writes
// code for, the way the generated code does.
type container struct{}

func (c *container) HashTreeRoot() ([ChunkSize]byte, error) {
	return HashWithDefaultHasher(c)
}

func (*container) HashTreeRootWith(hh *Hasher) error {
	indx := hh.Index()

	// uint64
	PutUint(hh, uint64(0x0102030405060708))

	// bool
	hh.PutBool(true)

	// A vector of 48 bytes: one padded chunk.
	hh.PutBytes(seq(48, 0))

	// A vector of 64 bytes: one chunk.
	hh.PutBytes(seq(64, 0))

	// A vector of 2592 bytes: 41 chunks.
	hh.PutBytes(seq(2592, 0))

	// A list of at most 1024 uint64 with 11 items.
	{
		subIndx := hh.Index()
		for i := uint64(1); i <= 11; i++ {
			AppendUint(hh, i)
		}
		hh.FillUpToChunk()
		hh.MerkleizeWithMixin(subIndx, 11, CalculateLimit(1024, 11, 8))
	}

	// A list of at most 1000 bytes with 100 bytes.
	{
		elemIndx := hh.Index()
		hh.AppendBytesPadded(seq(100, 0))
		hh.MerkleizeWithMixin(elemIndx, 100, (1000+63)/64)
	}

	// A list of at most 2048 bits with 77 bits, every third one set.
	bitlist, err := hex.DecodeString("49922449922449922429")
	if err != nil {
		return err
	}
	hh.PutBitlist(bitlist, 2048)

	// A list of at most 16 vectors of 64 bytes with 3 items.
	{
		subIndx := hh.Index()
		for i := range 3 {
			hh.Append(seq(64, i))
		}
		hh.MerkleizeWithMixin(subIndx, 3, 16)
	}

	hh.Merkleize(indx)
	return nil
}

func TestHasher_KnownAnswers(t *testing.T) {
	tests := []struct {
		name string
		put  func(hh *Hasher)
		want string
	}{
		{
			name: "vector of 48 bytes",
			put:  func(hh *Hasher) { hh.PutBytes(seq(48, 0)) },
			want: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f00000000000000000000000000000000",
		},
		{
			name: "vector of 2592 bytes",
			put:  func(hh *Hasher) { hh.PutBytes(seq(2592, 0)) },
			want: "abf7d1cd068b221f74d52cf2e0aadc5fecd3c963ef2c9f3a5168381e0f51f24637cec6b137bbae029812145edbf58c415bf533950d3f4703b526cbffcb99d295",
		},
		{
			name: "list of uint64",
			put: func(hh *Hasher) {
				indx := hh.Index()
				for i := uint64(1); i <= 11; i++ {
					AppendUint(hh, i)
				}
				hh.FillUpToChunk()
				hh.MerkleizeWithMixin(indx, 11, CalculateLimit(1024, 11, 8))
			},
			want: "aeb62caceb1dacb4bb84038933a6a80d36de59e9cb5e805abd9c3231dc025bfaa3fa9a9340fd61c5a9ff434f3507f8145e38d1193db458ae75efe57d6c2c7b35",
		},
		{
			name: "empty list of uint64",
			put: func(hh *Hasher) {
				indx := hh.Index()
				hh.FillUpToChunk()
				hh.MerkleizeWithMixin(indx, 0, CalculateLimit(1024, 0, 8))
			},
			want: "6e68b703761021b782bc4d1d4676ee16ac59c62db0bcf0aaf1c6ab4b05854db8d1de0fb0411261ba6319a91254a3494c7058c5d0c24ff88e6656475997240069",
		},
		{
			name: "list of bytes",
			put: func(hh *Hasher) {
				indx := hh.Index()
				hh.AppendBytesPadded(seq(100, 0))
				hh.MerkleizeWithMixin(indx, 100, (1000+63)/64)
			},
			want: "83fb05009e90ed5e6991ef7c733f750eb17898c937460e3d621238b43f7e767f7f31f69ac3eed3d956604b94a4796dca17440d0dfe3f895251e98238de7e1997",
		},
		{
			name: "bitlist",
			put: func(hh *Hasher) {
				bitlist, err := hex.DecodeString("49922449922449922429")
				require.NoError(t, err)
				hh.PutBitlist(bitlist, 2048)
			},
			want: "cc31330705dc5bdbcd6a735667aa9d5ea45836aa704036becfe9e59e22c47e834643b3d58467f8467b97518b5936a3a83f6f30623565c1498684ec9d918d3bec",
		},
		{
			name: "empty bitlist",
			put:  func(hh *Hasher) { hh.PutBitlist([]byte{1}, 2048) },
			want: "ec83623bf7d66c0e9a9a1b2267254501db524fb46f4052d020767f206ccbc59c48f391fa0d5012540f7816cbae38bb87735ad6a821daf92f10486826f68b872f",
		},
		{
			name: "list of vectors of 64 bytes",
			put: func(hh *Hasher) {
				indx := hh.Index()
				for i := range 3 {
					hh.Append(seq(64, i))
				}
				hh.MerkleizeWithMixin(indx, 3, 16)
			},
			want: "b54403177b0b799c4240e4cb793532c20b6d22e9a5bdc5c2bf7e490abbf52abb759f82a3d114d3a80bf7b4e969ea8c8125f884ed2b813c7f09e85d56eff23598",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hh := NewHasher()
			tt.put(hh)
			require.Equal(t, tt.want, rootHex(t, hh))
		})
	}
}

func TestHasher_Container(t *testing.T) {
	root, err := (&container{}).HashTreeRoot()
	require.NoError(t, err)
	require.Equal(t, "1fb44528c86045bac8faa3333b185fdfce61c2afcf5045eca69578e8f93da6503118b10708001baa9419a9f0ec467f53e375a26f43c194512610b11538fb1be0", hex.EncodeToString(root[:]))

	// The pool hands out a hasher that was used before. The root is the same.
	again, err := (&container{}).HashTreeRoot()
	require.NoError(t, err)
	require.Equal(t, root, again)
}

func TestHasher_PutUint(t *testing.T) {
	type slot uint64
	tests := []struct {
		name string
		put  func(hh *Hasher)
		want []byte
	}{
		{"uint8", func(hh *Hasher) { PutUint(hh, uint8(0xab)) }, []byte{0xab}},
		{"uint16", func(hh *Hasher) { PutUint(hh, uint16(0xabcd)) }, []byte{0xcd, 0xab}},
		{"uint32", func(hh *Hasher) { PutUint(hh, uint32(0x01020304)) }, []byte{4, 3, 2, 1}},
		{"uint64", func(hh *Hasher) { hh.PutUint64(0x0102030405060708) }, []byte{8, 7, 6, 5, 4, 3, 2, 1}},
		{"named uint64", func(hh *Hasher) { PutUint(hh, slot(0x0102030405060708)) }, []byte{8, 7, 6, 5, 4, 3, 2, 1}},
		{"false", func(hh *Hasher) { hh.PutBool(false) }, nil},
		{"true", func(hh *Hasher) { hh.PutBool(true) }, []byte{1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hh := NewHasher()
			tt.put(hh)
			var want [ChunkSize]byte
			copy(want[:], tt.want)
			got, err := hh.HashRoot()
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
}

func TestHasher_AppendUint(t *testing.T) {
	hh := NewHasher()
	AppendUint(hh, uint8(1))
	AppendUint(hh, uint16(0x0302))
	AppendUint(hh, uint32(0x07060504))
	AppendUint(hh, uint64(0x0f0e0d0c0b0a0908))
	require.Equal(t, 15, hh.Index())
	hh.FillUpToChunk()
	var want [ChunkSize]byte
	for i := range 15 {
		want[i] = byte(i + 1)
	}
	got, err := hh.HashRoot()
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestHasher_HashRoot_NeedsOneChunk(t *testing.T) {
	hh := NewHasher()
	_, err := hh.HashRoot()
	require.ErrorIs(t, err, ErrRootSizeInvalid)
	hh.PutBool(true)
	hh.PutBool(true)
	_, err = hh.HashRoot()
	require.ErrorIs(t, err, ErrRootSizeInvalid)
	hh.Reset()
	require.Equal(t, 0, hh.Index())
}

func TestCalculateLimit(t *testing.T) {
	require.Equal(t, uint64(128), CalculateLimit(1024, 11, 8))
	require.Equal(t, uint64(1), CalculateLimit(1, 1, 8))
	require.Equal(t, uint64(2), CalculateLimit(9, 0, 8))
	require.Equal(t, uint64(1), CalculateLimit(0, 0, 8))
	require.Equal(t, uint64(7), CalculateLimit(0, 7, 8))
}
