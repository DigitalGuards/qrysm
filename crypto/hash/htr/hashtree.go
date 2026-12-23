// Package htr implements the hash tree of SSZ: SHA-512 over chunks of 64 bytes.
package htr

import (
	"crypto/sha512"
	"math/bits"
	"runtime"
	"sync"
)

// ChunkSize is the size in bytes of a leaf, of an inner node and of the root of
// a hash tree.
const ChunkSize = sha512.Size

const minSliceSizeToParallelize = 5000

// ZeroHashes holds the roots of the trees that have only zero chunks as
// leaves, by depth of the tree. ZeroHashes[0] is the zero chunk.
var ZeroHashes = zeroHashes()

func zeroHashes() (hashes [100][ChunkSize]byte) {
	var pair [2 * ChunkSize]byte
	for i := 1; i < len(hashes); i++ {
		copy(pair[:ChunkSize], hashes[i-1][:])
		copy(pair[ChunkSize:], hashes[i-1][:])
		hashes[i] = sha512.Sum512(pair[:])
	}
	return hashes
}

// Depth returns the depth of the tree that has room for v leaves, which is
// the number of bits needed to tell v leaves apart.
func Depth(v uint64) uint8 {
	if v <= 1 {
		return 0
	}
	return uint8(bits.Len64(v - 1)) // lint:ignore uintcast -- At most 64.
}

// hashPairs hashes every two neighbouring chunks of the input into one chunk
// of the output. The output may be the first half of the input.
func hashPairs(outputList [][ChunkSize]byte, inputList [][ChunkSize]byte) {
	if len(inputList)%2 != 0 || len(outputList) < len(inputList)/2 {
		panic("hash tree layer with an odd number of chunks or too little room for the result") // lint:nopanic -- This should never panic.
	}
	var pair [2 * ChunkSize]byte
	for i := range len(inputList) / 2 {
		copy(pair[:ChunkSize], inputList[2*i][:])
		copy(pair[ChunkSize:], inputList[2*i+1][:])
		outputList[i] = sha512.Sum512(pair[:])
	}
}

func hashParallel(inputList [][ChunkSize]byte, outputList [][ChunkSize]byte, wg *sync.WaitGroup) {
	defer wg.Done()
	hashPairs(outputList, inputList)
}

// VectorizedSha512 takes a list of chunks and hashes every two neighbouring
// chunks into one. It returns the list of the results, which is half as long.
// Long lists are hashed on several CPUs.
func VectorizedSha512(inputList [][ChunkSize]byte) [][ChunkSize]byte {
	outputList := make([][ChunkSize]byte, len(inputList)/2)
	if len(inputList) < minSliceSizeToParallelize {
		hashPairs(outputList, inputList)
		return outputList
	}
	n := max(runtime.GOMAXPROCS(0)-1, 1)
	wg := sync.WaitGroup{}
	wg.Add(n)
	groupSize := len(inputList) / (2 * (n + 1))
	for j := range n {
		go hashParallel(inputList[j*2*groupSize:(j+1)*2*groupSize], outputList[j*groupSize:], &wg)
	}
	hashPairs(outputList[n*groupSize:], inputList[n*2*groupSize:])
	wg.Wait()
	return outputList
}

// merkleize returns the root of the tree that has room for limit leaves and
// whose first leaves are the chunks. The other leaves are zero chunks. It
// overwrites the chunks.
func merkleize(chunks [][ChunkSize]byte, limit uint64) [ChunkSize]byte {
	depth := Depth(limit)
	if len(chunks) == 0 {
		return ZeroHashes[depth]
	}
	for i := range depth {
		if len(chunks)%2 == 1 {
			chunks = append(chunks, ZeroHashes[i])
		}
		half := len(chunks) / 2
		hashPairs(chunks[:half], chunks)
		chunks = chunks[:half]
	}
	return chunks[0]
}
