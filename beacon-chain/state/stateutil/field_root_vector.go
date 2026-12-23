package stateutil

import (
	"github.com/pkg/errors"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/encoding/ssz"
)

func ArraysRoot(input [][]byte, length uint64) ([64]byte, error) {
	leaves := make([][64]byte, length)
	for i, chunk := range input {
		copy(leaves[i][:], chunk)
	}
	res, err := merkleize(leaves, length)
	if err != nil {
		return [64]byte{}, err
	}

	return res, nil
}

// RandaoMixRoot returns the hash tree root of a RANDAO mix. A mix is 64 bytes,
// one chunk, so it goes into the mixes vector as it is.
func RandaoMixRoot(mix [fieldparams.RandaoMixLength]byte) [64]byte {
	return mix
}

// RandaoMixRoots returns the hash tree roots of the given RANDAO mixes, which
// are the mixes themselves.
func RandaoMixRoots(mixes [][fieldparams.RandaoMixLength]byte) [][64]byte {
	return randaoMixRoots(mixes, uint64(len(mixes)))
}

// RandaoMixesRoot computes the hash tree root of the RANDAO mixes vector, whose
// leaves are the roots of the mixes. Mixes beyond length are ignored and
// missing ones count as zero.
func RandaoMixesRoot(mixes [][fieldparams.RandaoMixLength]byte, length uint64) ([64]byte, error) {
	return merkleize(randaoMixRoots(mixes, length), length)
}

// randaoMixRoots returns the roots of the first n mixes, taking a missing mix
// as zero.
func randaoMixRoots(mixes [][fieldparams.RandaoMixLength]byte, n uint64) [][64]byte {
	if n == 0 {
		return [][64]byte{}
	}
	if uint64(len(mixes)) > n {
		mixes = mixes[:n]
	}
	roots := make([][64]byte, n)
	copy(roots, mixes)
	return roots
}

func merkleize(leaves [][64]byte, length uint64) ([64]byte, error) {
	if len(leaves) == 0 {
		return [64]byte{}, errors.New("zero leaves provided")
	}
	if len(leaves) == 1 {
		return leaves[0], nil
	}
	hashLayer := leaves
	layers := make([][][64]byte, ssz.Depth(length)+1)
	layers[0] = hashLayer
	var err error
	_, hashLayer, err = MerkleizeTrieLeaves(layers, hashLayer)
	if err != nil {
		return [64]byte{}, err
	}
	root := hashLayer[0]
	return root, nil
}
