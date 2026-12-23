package stateutil

import (
	"encoding/binary"

	"github.com/pkg/errors"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	"github.com/theQRL/qrysm/encoding/ssz"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
)

// PendingAttRootWithHasher describes a method from which the hash tree root
// of a pending attestation is returned.
func PendingAttRootWithHasher(att *qrysmpb.PendingAttestation) ([64]byte, error) {
	var fieldRoots [][64]byte

	// Bitfield.
	aggregationRoot, err := ssz.BitlistRoot(att.AggregationBits, params.BeaconConfig().MaxValidatorsPerCommittee)
	if err != nil {
		return [64]byte{}, err
	}
	// Attestation data.
	attDataRoot, err := attDataRootWithHasher(att.Data)
	if err != nil {
		return [64]byte{}, err
	}
	inclusionBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(inclusionBuf, uint64(att.InclusionDelay))
	// Inclusion delay.
	inclusionRoot := bytesutil.ToBytes64(inclusionBuf)

	proposerBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(proposerBuf, uint64(att.ProposerIndex))
	// Proposer index.
	proposerRoot := bytesutil.ToBytes64(proposerBuf)

	fieldRoots = [][64]byte{aggregationRoot, attDataRoot, inclusionRoot, proposerRoot}

	return ssz.BitwiseMerkleize(fieldRoots, uint64(len(fieldRoots)), uint64(len(fieldRoots)))
}

func attDataRootWithHasher(data *qrysmpb.AttestationData) ([64]byte, error) {
	fieldRoots := make([][64]byte, 5)

	if data != nil {
		// Slot.
		slotBuf := make([]byte, 8)
		binary.LittleEndian.PutUint64(slotBuf, uint64(data.Slot))
		fieldRoots[0] = bytesutil.ToBytes64(slotBuf)

		// CommitteeIndex.
		indexBuf := make([]byte, 8)
		binary.LittleEndian.PutUint64(indexBuf, uint64(data.CommitteeIndex))
		fieldRoots[1] = bytesutil.ToBytes64(indexBuf)

		// Beacon block root.
		fieldRoots[2] = bytesutil.ToBytes64(data.BeaconBlockRoot)

		// Source
		sourceRoot, err := ssz.CheckpointRoot(data.Source)
		if err != nil {
			return [64]byte{}, errors.Wrap(err, "could not compute source checkpoint merkleization")
		}
		fieldRoots[3] = sourceRoot

		// Target
		fieldRoots[4], err = ssz.CheckpointRoot(data.Target)
		if err != nil {
			return [64]byte{}, errors.Wrap(err, "could not compute target checkpoint merkleization")
		}
	}

	return ssz.BitwiseMerkleize(fieldRoots, uint64(len(fieldRoots)), uint64(len(fieldRoots)))
}
