package htr

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math/bits"
	"sync"
)

// ErrRootSizeInvalid is returned by HashRoot when the hasher does not hold
// exactly one chunk.
var ErrRootSizeInvalid = errors.New("root must be 64 bytes")

var zeroChunk [ChunkSize]byte

// HashRoot is implemented by the types that have an SSZ hash tree root.
type HashRoot interface {
	HashTreeRoot() ([ChunkSize]byte, error)
	HashTreeRootWith(hh *Hasher) error
}

// HashWithDefaultHasher returns the hash tree root of v. It takes the hasher
// from DefaultHasherPool.
func HashWithDefaultHasher(v HashRoot) ([ChunkSize]byte, error) {
	hh := DefaultHasherPool.Get()
	if err := v.HashTreeRootWith(hh); err != nil {
		DefaultHasherPool.Put(hh)
		return [ChunkSize]byte{}, err
	}
	root, err := hh.HashRoot()
	DefaultHasherPool.Put(hh)
	return root, err
}

// DefaultHasherPool is the pool of hashers of HashWithDefaultHasher.
var DefaultHasherPool HasherPool

// HasherPool is a pool of hashers.
type HasherPool struct {
	pool sync.Pool
}

// Get returns a hasher that holds nothing.
func (hh *HasherPool) Get() *Hasher {
	h := hh.pool.Get()
	if h == nil {
		return NewHasher()
	}
	return h.(*Hasher)
}

// Put resets the hasher and returns it to the pool.
func (hh *HasherPool) Put(h *Hasher) {
	h.Reset()
	hh.pool.Put(h)
}

// Hasher computes hash tree roots. The code that sszgen generates for a type
// drives it: the code appends the leaves of a subtree to the hasher and then
// replaces them by the root of the subtree.
type Hasher struct {
	// buf holds the serialized leaves and the roots of the finished subtrees.
	buf []byte
	// tmp is scratch space for PutBitlist.
	tmp []byte
}

// NewHasher returns a hasher that holds nothing.
func NewHasher() *Hasher {
	return &Hasher{}
}

// Reset removes everything from the hasher.
func (h *Hasher) Reset() {
	h.buf = h.buf[:0]
}

// Index returns the position of the next byte in the hasher. Merkleize and
// MerkleizeWithMixin take it to find the start of a subtree.
func (h *Hasher) Index() int {
	return len(h.buf)
}

// Append appends b as it is.
func (h *Hasher) Append(b []byte) {
	h.buf = append(h.buf, b...)
}

// AppendBytesPadded appends b and pads it with zero bytes to whole chunks.
func (h *Hasher) AppendBytesPadded(b []byte) {
	h.buf = append(h.buf, b...)
	if rest := len(b) % ChunkSize; rest != 0 {
		h.buf = append(h.buf, zeroChunk[:ChunkSize-rest]...)
	}
}

// FillUpToChunk pads the hasher with zero bytes to whole chunks.
func (h *Hasher) FillUpToChunk() {
	if rest := len(h.buf) % ChunkSize; rest != 0 {
		h.buf = append(h.buf, zeroChunk[:ChunkSize-rest]...)
	}
}

type appendUints interface {
	~uint8 | ~uint16 | ~uint32 | ~uint64
}

// marshalUint appends the little-endian serialization of i.
func marshalUint[T appendUints](dst []byte, i T) []byte {
	// The number of one bits in the largest value of T is the width of T.
	switch bits.OnesCount64(uint64(^T(0))) {
	case 8:
		return append(dst, uint8(i))
	case 16:
		return binary.LittleEndian.AppendUint16(dst, uint16(i))
	case 32:
		return binary.LittleEndian.AppendUint32(dst, uint32(i))
	default:
		return binary.LittleEndian.AppendUint64(dst, uint64(i))
	}
}

// AppendUint appends the serialized integer without padding. It is for the
// elements of a list or vector of integers, which share chunks.
func AppendUint[T appendUints](h *Hasher, i T) {
	h.buf = marshalUint(h.buf, i)
}

// PutUint appends the integer as one chunk.
func PutUint[T appendUints](h *Hasher, i T) {
	indx := len(h.buf)
	h.buf = marshalUint(h.buf, i)
	h.buf = append(h.buf, zeroChunk[:ChunkSize-(len(h.buf)-indx)]...)
}

// PutUint64 appends the integer as one chunk.
func (h *Hasher) PutUint64(i uint64) {
	PutUint(h, i)
}

// PutBool appends the boolean as one chunk.
func (h *Hasher) PutBool(b bool) {
	indx := len(h.buf)
	h.buf = append(h.buf, zeroChunk[:]...)
	if b {
		h.buf[indx] = 1
	}
}

// PutBytes appends the root of a vector of bytes. A vector that fits into one
// chunk is its own root.
func (h *Hasher) PutBytes(b []byte) {
	if len(b) <= ChunkSize {
		h.AppendBytesPadded(b)
		return
	}
	indx := h.Index()
	h.AppendBytesPadded(b)
	h.Merkleize(indx)
}

// PutBitlist appends the root of a serialized bitlist that has room for
// maxSize bits.
func (h *Hasher) PutBitlist(bb []byte, maxSize uint64) {
	var size uint64
	h.tmp, size = parseBitlist(h.tmp[:0], bb)

	indx := h.Index()
	h.AppendBytesPadded(h.tmp)
	h.MerkleizeWithMixin(indx, size, (maxSize+8*ChunkSize-1)/(8*ChunkSize))
}

// parseBitlist appends the bits of the serialized bitlist buf to dst, without
// the bit that marks its length and without trailing zero bytes. It also
// returns the number of bits in the list. The serialized bitlist must have a
// last byte that is not zero.
func parseBitlist(dst, buf []byte) ([]byte, uint64) {
	msb := uint8(bits.Len8(buf[len(buf)-1])) - 1 // lint:ignore uintcast -- At most 8.
	size := uint64(8*(len(buf)-1) + int(msb))    // lint:ignore uintcast -- Not negative.

	dst = append(dst, buf...)
	dst[len(dst)-1] &^= uint8(1 << msb)

	newLen := len(dst)
	for i := len(dst) - 1; i >= 0; i-- {
		if dst[i] != 0x00 {
			break
		}
		newLen = i
	}
	return dst[:newLen], size
}

// CalculateLimit returns the number of chunks of a list that has room for
// maxCapacity items of size bytes each. For a list without room it returns
// the number of chunks of the numItems items it holds, and at least one.
func CalculateLimit(maxCapacity, numItems, size uint64) uint64 {
	limit := (maxCapacity*size + ChunkSize - 1) / ChunkSize
	if limit != 0 {
		return limit
	}
	if numItems == 0 {
		return 1
	}
	return numItems
}

// Merkleize replaces what was appended from position indx on by the root of
// the tree over it.
func (h *Hasher) Merkleize(indx int) {
	root := merkleizeBytes(h.buf[indx:], 0)
	h.buf = append(h.buf[:indx], root[:]...)
}

// MerkleizeWithMixin replaces what was appended from position indx on by the
// root of a list: the root of the tree that has room for limit chunks, hashed
// together with num, the number of items in the list.
func (h *Hasher) MerkleizeWithMixin(indx int, num, limit uint64) {
	root := merkleizeBytes(h.buf[indx:], limit)

	var pair [2 * ChunkSize]byte
	copy(pair[:ChunkSize], root[:])
	binary.LittleEndian.PutUint64(pair[ChunkSize:], num)
	mixed := sha512.Sum512(pair[:])
	h.buf = append(h.buf[:indx], mixed[:]...)
}

// HashRoot returns the one chunk that the hasher holds: the root.
func (h *Hasher) HashRoot() (res [ChunkSize]byte, err error) {
	if len(h.buf) != ChunkSize {
		err = ErrRootSizeInvalid
		return
	}
	copy(res[:], h.buf)
	return
}

// merkleizeBytes returns the root of the tree over the chunks of input. The
// tree has room for limit chunks, or for the chunks of the input when limit
// is zero.
func merkleizeBytes(input []byte, limit uint64) [ChunkSize]byte {
	chunks := make([][ChunkSize]byte, (len(input)+ChunkSize-1)/ChunkSize)
	for i := range chunks {
		copy(chunks[i][:], input[i*ChunkSize:])
	}
	if limit == 0 {
		limit = uint64(len(chunks))
	}
	return merkleize(chunks, limit)
}
