package stateutil

import (
	"encoding/binary"

	"github.com/pkg/errors"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/encoding/ssz"
)

// ParticipationBitsRoot computes the HashTreeRoot merkleization of
// participation roots.
func ParticipationBitsRoot(bits []byte) ([64]byte, error) {
	chunkedRoots, err := packParticipationBits(bits)
	if err != nil {
		return [64]byte{}, err
	}

	limit := (uint64(fieldparams.ValidatorRegistryLimit + 63)) / 64

	bytesRoot, err := ssz.BitwiseMerkleize(chunkedRoots, uint64(len(chunkedRoots)), limit)
	if err != nil {
		return [64]byte{}, errors.Wrap(err, "could not compute merkleization")
	}

	bytesRootBufRoot := make([]byte, 64)
	binary.LittleEndian.PutUint64(bytesRootBufRoot[:8], uint64(len(bits)))
	return ssz.MixInLength(bytesRoot, bytesRootBufRoot), nil
}

// packParticipationBits into chunks. It'll pad the last chunk with zero bytes if
// it does not have length bytes per chunk.
func packParticipationBits(bytes []byte) ([][64]byte, error) {
	numItems := len(bytes)
	chunks := make([][64]byte, 0, numItems/64)
	for i := 0; i < numItems; i += 64 {
		// We create our upper bound index of the chunk, if it is greater than numItems,
		// we set it as numItems itself.
		j := min(i+64, numItems)
		// We create chunks from the list of items based on the
		// indices determined above.
		var chunk [64]byte
		copy(chunk[:], bytes[i:j])
		chunks = append(chunks, chunk)
	}

	if len(chunks) == 0 {
		return chunks, nil
	}

	return chunks, nil
}
