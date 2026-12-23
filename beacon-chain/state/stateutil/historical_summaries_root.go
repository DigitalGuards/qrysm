package stateutil

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/pkg/errors"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/encoding/ssz"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
)

func HistoricalSummariesRoot(summaries []*qrysmpb.HistoricalSummary) ([64]byte, error) {
	max := uint64(fieldparams.HistoricalRootsLength)
	if uint64(len(summaries)) > max {
		return [64]byte{}, fmt.Errorf("historical summary exceeds max length %d", max)
	}

	roots := make([][64]byte, len(summaries))
	for i := range summaries {
		r, err := summaries[i].HashTreeRoot()
		if err != nil {
			return [64]byte{}, errors.Wrap(err, "could not merkleize historical summary")
		}
		roots[i] = r
	}

	summariesRoot, err := ssz.BitwiseMerkleize(roots, uint64(len(roots)), fieldparams.HistoricalRootsLength)
	if err != nil {
		return [64]byte{}, errors.Wrap(err, "could not compute historical summaries merkleization")
	}
	summariesLenBuf := new(bytes.Buffer)
	if err := binary.Write(summariesLenBuf, binary.LittleEndian, uint64(len(summaries))); err != nil {
		return [64]byte{}, errors.Wrap(err, "could not marshal historical summary length")
	}
	// We need to mix in the length of the slice.
	summariesLenRoot := make([]byte, 64)
	copy(summariesLenRoot, summariesLenBuf.Bytes())
	res := ssz.MixInLength(summariesRoot, summariesLenRoot)
	return res, nil
}
