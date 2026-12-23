package primitives

import (
	"github.com/theQRL/qrysm/crypto/hash/htr"
)

// SSZBytes --
type SSZBytes []byte

// HashTreeRoot --
func (b *SSZBytes) HashTreeRoot() ([64]byte, error) {
	return htr.HashWithDefaultHasher(b)
}

// HashTreeRootWith --
func (b *SSZBytes) HashTreeRootWith(hh *htr.Hasher) error {
	indx := hh.Index()
	hh.PutBytes(*b)
	hh.Merkleize(indx)
	return nil
}
