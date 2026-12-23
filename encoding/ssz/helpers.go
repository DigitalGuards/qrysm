// Package ssz defines HashTreeRoot utility functions.
package ssz

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"reflect"

	"github.com/pkg/errors"
	"github.com/theQRL/go-bitfield"
	"github.com/theQRL/qrysm/crypto/hash/htr"
	"github.com/theQRL/qrysm/encoding/bytesutil"
)

const (
	bytesPerChunk = htr.ChunkSize
	bitsPerChunk  = 8 * bytesPerChunk
)

// BitlistRoot returns the mix in length of a bitwise Merkleized bitfield.
// A bitlist encoding must carry its length bit in a non-zero final byte; an
// empty byte slice or a zero final byte is malformed and is rejected rather
// than hashed as an empty bitlist. Pointer implementations of the interface
// are validated the same way, and a nil pointer is rejected instead of
// panicking inside its value-receiver methods.
func BitlistRoot(bfield bitfield.Bitfield, maxCapacity uint64) ([64]byte, error) {
	if bfield == nil {
		return [64]byte{}, errors.New("bitlist is nil")
	}
	if v := reflect.ValueOf(bfield); v.Kind() == reflect.Pointer && v.IsNil() {
		return [64]byte{}, errors.New("bitlist is nil")
	}
	var bl bitfield.Bitlist
	isBitlist := true
	switch b := bfield.(type) {
	case bitfield.Bitlist:
		bl = b
	case *bitfield.Bitlist:
		bl = *b
	default:
		isBitlist = false
	}
	if isBitlist && (len(bl) == 0 || bl[len(bl)-1] == 0) {
		return [64]byte{}, errors.New("bitlist has no length bit")
	}
	if bfield.Len() > maxCapacity {
		return [64]byte{}, errors.New("bitlist exceeds maximum capacity")
	}
	limit := maxCapacity / bitsPerChunk
	if maxCapacity%bitsPerChunk != 0 {
		limit++
	}
	if bfield.Len() == 0 {
		length := make([]byte, 64)
		root, err := BitwiseMerkleize([][64]byte{}, 0, limit)
		if err != nil {
			return [64]byte{}, err
		}
		return MixInLength(root, length), nil
	}
	chunks, err := PackByChunk([][]byte{bfield.Bytes()})
	if err != nil {
		return [64]byte{}, err
	}
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, binary.LittleEndian, bfield.Len()); err != nil {
		return [64]byte{}, err
	}
	output := make([]byte, 64)
	copy(output, buf.Bytes())
	root, err := BitwiseMerkleize(chunks, uint64(len(chunks)), limit)
	if err != nil {
		return [64]byte{}, err
	}
	return MixInLength(root, output), nil
}

// BitwiseMerkleize - given ordered BYTES_PER_CHUNK-byte chunks, if necessary utilize
// zero chunks so that the number of chunks is a power of two, Merkleize the chunks,
// and return the root.
// Note that merkleize on a single chunk is simply that chunk, i.e. the identity
// when the number of chunks is one.
func BitwiseMerkleize(chunks [][64]byte, count, limit uint64) ([64]byte, error) {
	if count != uint64(len(chunks)) {
		return [64]byte{}, errors.Errorf("chunk count %d does not match the %d chunks provided", count, len(chunks))
	}
	if count > limit {
		return [64]byte{}, errors.New("merkleizing list that is too large, over limit")
	}
	return MerkleizeVector(chunks, limit), nil
}

// PackByChunk a given byte array's final chunk with zeroes if needed.
func PackByChunk(serializedItems [][]byte) ([][bytesPerChunk]byte, error) {
	var emptyChunk [bytesPerChunk]byte
	// If there are no items, we return an empty chunk.
	if len(serializedItems) == 0 {
		return [][bytesPerChunk]byte{emptyChunk}, nil
	}
	aligned := true
	for _, item := range serializedItems {
		if len(item) != bytesPerChunk {
			aligned = false
			break
		}
	}
	if aligned {
		// If each item has exactly BYTES_PER_CHUNK length, we return the list of serialized items.
		chunks := make([][bytesPerChunk]byte, 0, len(serializedItems))
		for _, c := range serializedItems {
			chunks = append(chunks, bytesutil.ToBytes64(c))
		}
		return chunks, nil
	}
	// We flatten the list in order to pack its items into byte chunks correctly.
	orderedItems := make([]byte, 0, len(serializedItems)*len(serializedItems[0]))
	for _, item := range serializedItems {
		orderedItems = append(orderedItems, item...)
	}
	// If all our serialized item slices are length zero, we
	// exit early.
	if len(orderedItems) == 0 {
		return [][bytesPerChunk]byte{emptyChunk}, nil
	}
	numItems := len(orderedItems)
	var chunks [][bytesPerChunk]byte
	for i := 0; i < numItems; i += bytesPerChunk {
		// We create our upper bound index of the chunk, if it is greater than numItems,
		// we set it as numItems itself.
		j := min(i+bytesPerChunk, numItems)
		// We create chunks from the list of items based on the
		// indices determined above.
		// Right-pad the last chunk with zero bytes if it does not
		// have length bytesPerChunk from the helper.
		// The ToBytes64 helper allocates a 64-byte array, before
		// copying the ordered items in. This ensures that even if
		// the last chunk is != 64 in length, we will right-pad it with
		// zero bytes.
		chunks = append(chunks, bytesutil.ToBytes64(orderedItems[i:j]))
	}

	return chunks, nil
}

// MixInLength appends hash length to root
func MixInLength(root [64]byte, length []byte) [64]byte {
	var hash [64]byte
	h := sha512.New()
	h.Write(root[:])
	h.Write(length)
	// The hash interface never returns an error, for that reason
	// we are not handling the error below. For reference, it is
	// stated here https://golang.org/pkg/hash/#Hash
	// #nosec G104
	h.Sum(hash[:0])
	return hash
}
