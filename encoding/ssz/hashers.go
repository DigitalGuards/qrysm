package ssz

import (
	"encoding/binary"

	"github.com/theQRL/qrysm/crypto/hash/htr"
)

// HashFn is the generic hash function signature.
type HashFn func(input []byte) [htr.ChunkSize]byte

// Hasher describes an interface through which we can
// perform hash operations on byte arrays,indices,etc.
type Hasher interface {
	Hash(a []byte) [htr.ChunkSize]byte
	Combi(a [htr.ChunkSize]byte, b [htr.ChunkSize]byte) [htr.ChunkSize]byte
	MixIn(a [htr.ChunkSize]byte, i uint64) [htr.ChunkSize]byte
}

// HasherFunc defines a structure to hold a hash function and can be used for multiple rounds of
// hashing.
type HasherFunc struct {
	b        [2 * htr.ChunkSize]byte
	hashFunc HashFn
}

// NewHasherFunc is the constructor for the object
// that fulfills the Hasher interface.
func NewHasherFunc(h HashFn) *HasherFunc {
	return &HasherFunc{
		b:        [2 * htr.ChunkSize]byte{},
		hashFunc: h,
	}
}

// Hash utilizes the provided hash function for
// the object.
func (h *HasherFunc) Hash(a []byte) [htr.ChunkSize]byte {
	return h.hashFunc(a)
}

// Combi appends the two inputs and hashes them.
func (h *HasherFunc) Combi(a, b [htr.ChunkSize]byte) [htr.ChunkSize]byte {
	copy(h.b[:htr.ChunkSize], a[:])
	copy(h.b[htr.ChunkSize:], b[:])
	return h.Hash(h.b[:])
}

// MixIn works like Combi, but using an integer as the second input.
func (h *HasherFunc) MixIn(a [htr.ChunkSize]byte, i uint64) [htr.ChunkSize]byte {
	copy(h.b[:htr.ChunkSize], a[:])
	clear(h.b[htr.ChunkSize:])
	binary.LittleEndian.PutUint64(h.b[htr.ChunkSize:], i)
	return h.Hash(h.b[:])
}
