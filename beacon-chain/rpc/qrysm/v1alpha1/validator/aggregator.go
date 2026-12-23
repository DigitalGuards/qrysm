package validator

import (
	"bytes"
	"context"

	"github.com/theQRL/qrysm/beacon-chain/core/helpers"
	"github.com/theQRL/qrysm/beacon-chain/rpc/core"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/time/slots"
	"go.opencensus.io/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SubmitAggregateSelectionProof is called by a validator when its assigned to be an aggregator.
// The aggregator submits the selection proof to obtain the aggregated attestation
// object to sign over.
func (vs *Server) SubmitAggregateSelectionProof(ctx context.Context, req *qrysmpb.AggregateSelectionRequest) (*qrysmpb.AggregateSelectionResponse, error) {
	ctx, span := trace.StartSpan(ctx, "AggregatorServer.SubmitAggregateSelectionProof")
	defer span.End()
	span.AddAttributes(trace.Int64Attribute("slot", int64(req.Slot)))

	if vs.SyncChecker.Syncing() {
		return nil, status.Errorf(codes.Unavailable, "Syncing to latest head, not ready to respond")
	}

	// An optimistic validator MUST NOT participate in attestation. (i.e., sign across the DOMAIN_BEACON_ATTESTER, DOMAIN_SELECTION_PROOF or DOMAIN_AGGREGATE_AND_PROOF domains).
	if err := vs.optimisticStatus(ctx); err != nil {
		return nil, err
	}

	st, headRoot, err := vs.HeadFetcher.HeadStateAndRoot(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not determine head state: %v", err)
	}

	validatorIndex, exists := st.ValidatorIndexByPubkey(bytesutil.ToBytes2592(req.PublicKey))
	if !exists {
		return nil, status.Error(codes.Internal, "Could not locate validator index in DB")
	}

	epoch := slots.ToEpoch(req.Slot)
	activeValidatorIndices, err := helpers.ActiveValidatorIndices(ctx, st, epoch)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not get validators: %v", err)
	}
	seed, err := helpers.Seed(st, epoch, params.BeaconConfig().DomainBeaconAttester)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not get seed: %v", err)
	}
	committee, err := helpers.BeaconCommittee(ctx, activeValidatorIndices, seed, req.Slot, req.CommitteeIndex)
	if err != nil {
		return nil, err
	}

	// Check if the validator is an aggregator
	selectionSeed, err := helpers.AggregatorSelectionSeed(st, epoch)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not get aggregator selection seed: %v", err)
	}
	isAggregator, err := helpers.IsAggregator(uint64(len(committee)), selectionSeed[:], req.Slot, req.CommitteeIndex, validatorIndex)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not get aggregator status: %v", err)
	}
	if !isAggregator {
		return nil, status.Errorf(codes.InvalidArgument, "Validator is not an aggregator")
	}

	aggregatedAtts, err := vs.withHeadCommittees(ctx, headRoot, epoch, vs.AttPool.AggregatedAttestationsBySlotIndex(ctx, req.Slot, req.CommitteeIndex))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not filter attestations: %v", err)
	}
	// Filter out the best aggregated attestation (ie. the one with the most aggregated bits).
	if len(aggregatedAtts) == 0 {
		aggregatedAtts, err = vs.withHeadCommittees(ctx, headRoot, epoch, vs.AttPool.UnaggregatedAttestationsBySlotIndex(ctx, req.Slot, req.CommitteeIndex))
		if err != nil {
			return nil, status.Errorf(codes.Internal, "Could not filter attestations: %v", err)
		}
		if len(aggregatedAtts) == 0 {
			return nil, status.Errorf(codes.NotFound, "Could not find attestation for slot and committee in pool")
		}
	}

	var indexInCommittee uint64
	for i, idx := range committee {
		if idx == validatorIndex {
			indexInCommittee = uint64(i)
		}
	}

	best := aggregatedAtts[0]
	for _, aggregatedAtt := range aggregatedAtts[1:] {
		// The aggregator should prefer an attestation that they have signed. We check this by
		// looking at the attestation's committee index against the validator's committee index
		// and check the aggregate bits to ensure the validator's index is set.
		if aggregatedAtt.Data.CommitteeIndex == req.CommitteeIndex &&
			aggregatedAtt.AggregationBits.BitAt(indexInCommittee) &&
			(!best.AggregationBits.BitAt(indexInCommittee) ||
				aggregatedAtt.AggregationBits.Count() > best.AggregationBits.Count()) {
			best = aggregatedAtt
		}

		// If the "best" still doesn't contain the validator's index, check the aggregation bits to
		// choose the attestation with the most bits set.
		if !best.AggregationBits.BitAt(indexInCommittee) &&
			aggregatedAtt.AggregationBits.Count() > best.AggregationBits.Count() {
			best = aggregatedAtt
		}
	}
	a := &qrysmpb.AggregateAttestationAndProof{
		Aggregate:       best,
		SelectionProof:  req.SlotSignature,
		AggregatorIndex: validatorIndex,
	}
	return &qrysmpb.AggregateSelectionResponse{AggregateAndProof: a}, nil
}

// withHeadCommittees returns the attestations from branches that have the committees of the head in this
// epoch. The committees follow from the chain up to the end of the epoch before the previous one. The pool
// also holds attestations of branches that split off earlier. There, the same slot and committee index
// belong to other validators, and peers reject an aggregate whose aggregator is not in the committee.
func (vs *Server) withHeadCommittees(ctx context.Context, headRoot []byte, epoch primitives.Epoch, atts []*qrysmpb.Attestation) ([]*qrysmpb.Attestation, error) {
	lookahead := params.BeaconConfig().MinSeedLookahead
	if len(atts) == 0 || epoch <= lookahead {
		return atts, nil
	}
	start, err := slots.EpochStart(epoch - lookahead)
	if err != nil {
		return nil, err
	}
	headAncestor, err := vs.ForkchoiceFetcher.Ancestor(ctx, headRoot, start-1)
	if err != nil {
		return nil, err
	}

	res := make([]*qrysmpb.Attestation, 0, len(atts))
	sameCommittees := make(map[[64]byte]bool) // by target root
	for _, att := range atts {
		root := bytesutil.ToBytes64(att.Data.Target.Root)
		same, ok := sameCommittees[root]
		if !ok {
			ancestor, err := vs.ForkchoiceFetcher.Ancestor(ctx, root[:], start-1)
			if err != nil {
				log.WithError(err).Debug("Could not get the branch of a pooled attestation")
			}
			same = err == nil && bytes.Equal(ancestor, headAncestor)
			sameCommittees[root] = same
		}
		if same {
			res = append(res, att)
		}
	}
	return res, nil
}

// SubmitSignedAggregateSelectionProof is called by a validator to broadcast a signed
// aggregated and proof object.
func (vs *Server) SubmitSignedAggregateSelectionProof(
	ctx context.Context,
	req *qrysmpb.SignedAggregateSubmitRequest,
) (*qrysmpb.SignedAggregateSubmitResponse, error) {
	if err := vs.CoreService.SubmitSignedAggregateSelectionProof(ctx, req); err != nil {
		return nil, status.Errorf(core.ErrorReasonToGRPC(err.Reason), "Could not submit aggregate: %v", err.Err)
	}
	return &qrysmpb.SignedAggregateSubmitResponse{}, nil
}
