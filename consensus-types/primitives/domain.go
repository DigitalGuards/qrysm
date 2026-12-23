package primitives

import (
	"fmt"

	fssz "github.com/prysmaticlabs/fastssz"
	"github.com/theQRL/qrysm/crypto/hash/htr"
)

var _ htr.HashRoot = (Domain)([]byte{})
var _ fssz.Marshaler = (*Domain)(nil)
var _ fssz.Unmarshaler = (*Domain)(nil)

// Domain represents a 64 bytes domain object in QRL beacon chain consensus.
type Domain []byte

// HashTreeRoot --
func (d Domain) HashTreeRoot() ([64]byte, error) {
	return htr.HashWithDefaultHasher(d)
}

// HashTreeRootWith --
func (d Domain) HashTreeRootWith(hh *htr.Hasher) error {
	if len(d) != 64 {
		return fmt.Errorf("expected domain of length 64 received %d", len(d))
	}
	hh.PutBytes(d[:])
	return nil
}

// UnmarshalSSZ --
func (d *Domain) UnmarshalSSZ(buf []byte) error {
	if len(buf) != d.SizeSSZ() {
		return fmt.Errorf("expected buffer of length %d received %d", d.SizeSSZ(), len(buf))
	}

	var b [64]byte
	item := Domain(b[:])
	copy(item, buf)
	*d = item
	return nil
}

// MarshalSSZTo --
func (d *Domain) MarshalSSZTo(dst []byte) ([]byte, error) {
	marshalled, err := d.MarshalSSZ()
	if err != nil {
		return nil, err
	}
	return append(dst, marshalled...), nil
}

// MarshalSSZ --
func (d *Domain) MarshalSSZ() ([]byte, error) {
	if len(*d) != d.SizeSSZ() {
		return nil, fmt.Errorf("expected domain of length %d received %d", d.SizeSSZ(), len(*d))
	}
	return *d, nil
}

// SizeSSZ --
func (_ *Domain) SizeSSZ() int {
	return 64
}
