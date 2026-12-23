package stateutil

// RootsArrayHashTreeRoot computes the Merkle root of arrays of 64-byte hashes, such as [64][64]byte
// according to the Simple Serialize specification of Ethereum.
func RootsArrayHashTreeRoot(vals [][]byte, length uint64) ([64]byte, error) {
	return ArraysRoot(vals, length)
}
