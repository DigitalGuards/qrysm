package validator

import (
	"context"
	"testing"
	"time"

	"github.com/theQRL/go-bitfield"
	mock "github.com/theQRL/qrysm/beacon-chain/blockchain/testing"
	"github.com/theQRL/qrysm/beacon-chain/core/helpers"
	"github.com/theQRL/qrysm/beacon-chain/core/signing"
	doublylinkedtree "github.com/theQRL/qrysm/beacon-chain/forkchoice/doubly-linked-tree"
	"github.com/theQRL/qrysm/beacon-chain/operations/attestations"
	mockp2p "github.com/theQRL/qrysm/beacon-chain/p2p/testing"
	"github.com/theQRL/qrysm/beacon-chain/rpc/core"
	"github.com/theQRL/qrysm/beacon-chain/state"
	state_native "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	mockSync "github.com/theQRL/qrysm/beacon-chain/sync/initial-sync/testing"
	field_params "github.com/theQRL/qrysm/config/fieldparams"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/crypto/ml_dsa_87"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/proto/qrysm/v1alpha1/attestation"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
)

func TestSubmitAggregateAndProof_Syncing(t *testing.T) {
	ctx := context.Background()

	s, err := state_native.InitializeFromProtoUnsafeZond(&qrysmpb.BeaconStateZond{})
	require.NoError(t, err)

	aggregatorServer := &Server{
		HeadFetcher: &mock.ChainService{State: s},
		SyncChecker: &mockSync.Sync{IsSyncing: true},
	}

	req := &qrysmpb.AggregateSelectionRequest{CommitteeIndex: 1}
	wanted := "Syncing to latest head, not ready to respond"
	_, err = aggregatorServer.SubmitAggregateSelectionProof(ctx, req)
	assert.ErrorContains(t, wanted, err)
}

func TestSubmitAggregateAndProof_CantFindValidatorIndex(t *testing.T) {
	ctx := context.Background()

	s, err := state_native.InitializeFromProtoZond(&qrysmpb.BeaconStateZond{
		RandaoMixes: make([][]byte, params.BeaconConfig().EpochsPerHistoricalVector),
	})
	require.NoError(t, err)

	server := &Server{
		HeadFetcher:           &mock.ChainService{State: s},
		SyncChecker:           &mockSync.Sync{IsSyncing: false},
		TimeFetcher:           &mock.ChainService{Genesis: time.Now()},
		OptimisticModeFetcher: &mock.ChainService{Optimistic: false},
	}

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte{'A'})
	require.NoError(t, err)
	req := &qrysmpb.AggregateSelectionRequest{CommitteeIndex: 1, SlotSignature: sig.Marshal(), PublicKey: pubKey(3)}
	wanted := "Could not locate validator index in DB"
	_, err = server.SubmitAggregateSelectionProof(ctx, req)
	assert.ErrorContains(t, wanted, err)
}

func TestSubmitAggregateAndProof_IsAggregatorAndNoAtts(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	params.OverrideBeaconConfig(params.MinimalSpecConfig())
	ctx := context.Background()

	s, keys := util.DeterministicGenesisStateZond(t, 32)
	committee, err := helpers.BeaconCommitteeFromState(ctx, s, 0, 0)
	require.NoError(t, err)
	require.NotEqual(t, 0, len(committee))

	server := &Server{
		HeadFetcher:           &mock.ChainService{State: s},
		SyncChecker:           &mockSync.Sync{IsSyncing: false},
		AttPool:               attestations.NewPool(),
		TimeFetcher:           &mock.ChainService{Genesis: time.Now()},
		OptimisticModeFetcher: &mock.ChainService{Optimistic: false},
	}

	key := keys[committee[0]]
	sig, err := key.Sign([]byte{'A'})
	require.NoError(t, err)
	req := &qrysmpb.AggregateSelectionRequest{SlotSignature: sig.Marshal(), PublicKey: key.PublicKey().Marshal()}

	_, err = server.SubmitAggregateSelectionProof(ctx, req)
	assert.ErrorContains(t, "Could not find attestation for slot and committee in pool", err)
}

func TestSubmitAggregateAndProof_UnaggregateOk(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	c := params.MinimalSpecConfig().Copy()
	c.TargetAggregatorsPerCommittee = 8
	params.OverrideBeaconConfig(c)

	ctx := context.Background()

	beaconState, privKeys := util.DeterministicGenesisStateZond(t, 64)
	att0, err := generateUnaggregatedAtt(beaconState, 0, privKeys)
	require.NoError(t, err)
	err = beaconState.SetSlot(beaconState.Slot() + params.BeaconConfig().MinAttestationInclusionDelay)
	require.NoError(t, err)

	aggregatorServer := &Server{
		HeadFetcher:           &mock.ChainService{State: beaconState},
		SyncChecker:           &mockSync.Sync{IsSyncing: false},
		AttPool:               attestations.NewPool(),
		P2P:                   &mockp2p.MockBroadcaster{},
		TimeFetcher:           &mock.ChainService{Genesis: time.Now()},
		OptimisticModeFetcher: &mock.ChainService{Optimistic: false},
	}

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte{'B'})
	require.NoError(t, err)
	v, err := beaconState.ValidatorAtIndex(1)
	require.NoError(t, err)
	pubKey := v.PublicKey
	req := &qrysmpb.AggregateSelectionRequest{CommitteeIndex: 1, SlotSignature: sig.Marshal(), PublicKey: pubKey}

	require.NoError(t, aggregatorServer.AttPool.SaveUnaggregatedAttestation(att0))
	_, err = aggregatorServer.SubmitAggregateSelectionProof(ctx, req)
	require.NoError(t, err)
}

func TestSubmitAggregateAndProof_AggregateOk(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	c := params.MinimalSpecConfig().Copy()
	c.TargetAggregatorsPerCommittee = 8
	params.OverrideBeaconConfig(c)

	ctx := context.Background()

	beaconState, privKeys := util.DeterministicGenesisStateZond(t, 64)
	att0, err := generateAtt(beaconState, 0, privKeys)
	require.NoError(t, err)
	att1, err := generateAtt(beaconState, 2, privKeys)
	require.NoError(t, err)

	err = beaconState.SetSlot(beaconState.Slot() + params.BeaconConfig().MinAttestationInclusionDelay)
	require.NoError(t, err)

	aggregatorServer := &Server{
		HeadFetcher:           &mock.ChainService{State: beaconState},
		SyncChecker:           &mockSync.Sync{IsSyncing: false},
		AttPool:               attestations.NewPool(),
		P2P:                   &mockp2p.MockBroadcaster{},
		TimeFetcher:           &mock.ChainService{Genesis: time.Now()},
		OptimisticModeFetcher: &mock.ChainService{Optimistic: false},
	}

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte{'B'})
	require.NoError(t, err)
	v, err := beaconState.ValidatorAtIndex(1)
	require.NoError(t, err)
	pubKey := v.PublicKey
	req := &qrysmpb.AggregateSelectionRequest{CommitteeIndex: 1, SlotSignature: sig.Marshal(), PublicKey: pubKey}

	require.NoError(t, aggregatorServer.AttPool.SaveAggregatedAttestation(att0))
	require.NoError(t, aggregatorServer.AttPool.SaveAggregatedAttestation(att1))
	_, err = aggregatorServer.SubmitAggregateSelectionProof(ctx, req)
	require.NoError(t, err)
}

func TestSubmitAggregateAndProof_AggregateNotOk(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	c := params.MinimalSpecConfig().Copy()
	c.TargetAggregatorsPerCommittee = 8
	params.OverrideBeaconConfig(c)

	ctx := context.Background()

	beaconState, _ := util.DeterministicGenesisStateZond(t, 64)
	require.NoError(t, beaconState.SetSlot(beaconState.Slot()+params.BeaconConfig().MinAttestationInclusionDelay))

	aggregatorServer := &Server{
		HeadFetcher:           &mock.ChainService{State: beaconState},
		SyncChecker:           &mockSync.Sync{IsSyncing: false},
		AttPool:               attestations.NewPool(),
		P2P:                   &mockp2p.MockBroadcaster{},
		TimeFetcher:           &mock.ChainService{Genesis: time.Now()},
		OptimisticModeFetcher: &mock.ChainService{Optimistic: false},
	}

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte{'B'})
	require.NoError(t, err)
	v, err := beaconState.ValidatorAtIndex(1)
	require.NoError(t, err)
	pubKey := v.PublicKey
	req := &qrysmpb.AggregateSelectionRequest{CommitteeIndex: 1, SlotSignature: sig.Marshal(), PublicKey: pubKey}

	_, err = aggregatorServer.SubmitAggregateSelectionProof(ctx, req)
	assert.ErrorContains(t, "Could not find attestation for slot and committee in pool", err)

	aggregatedAtts := aggregatorServer.AttPool.AggregatedAttestations()
	assert.Equal(t, 0, len(aggregatedAtts), "Wanted aggregated attestation")
}

func generateAtt(state state.ReadOnlyBeaconState, index uint64, privKeys []ml_dsa_87.MLDSA87Key) (*qrysmpb.Attestation, error) {
	aggBits := bitfield.NewBitlist(4)
	aggBits.SetBitAt(index, true)
	aggBits.SetBitAt(index+1, true)
	att := util.HydrateAttestation(&qrysmpb.Attestation{
		Data:            &qrysmpb.AttestationData{CommitteeIndex: 1},
		AggregationBits: aggBits,
	})
	committee, err := helpers.BeaconCommitteeFromState(context.Background(), state, att.Data.Slot, att.Data.CommitteeIndex)
	if err != nil {
		return nil, err
	}
	attestingIndices, err := attestation.AttestingIndices(att.AggregationBits, committee)
	if err != nil {
		return nil, err
	}

	sigs := make([][]byte, len(attestingIndices))
	var zeroSig [4627]byte
	att.Signatures = [][]byte{zeroSig[:]}

	for i, indice := range attestingIndices {
		sb, err := signing.ComputeDomainAndSign(state, 0, att.Data, params.BeaconConfig().DomainBeaconAttester, privKeys[indice])
		if err != nil {
			return nil, err
		}
		sigs[i] = sb
	}

	att.Signatures = sigs

	return att, nil
}

func generateUnaggregatedAtt(state state.ReadOnlyBeaconState, index uint64, privKeys []ml_dsa_87.MLDSA87Key) (*qrysmpb.Attestation, error) {
	aggBits := bitfield.NewBitlist(4)
	aggBits.SetBitAt(index, true)
	att := util.HydrateAttestation(&qrysmpb.Attestation{
		Data: &qrysmpb.AttestationData{
			CommitteeIndex: 1,
		},
		AggregationBits: aggBits,
	})
	committee, err := helpers.BeaconCommitteeFromState(context.Background(), state, att.Data.Slot, att.Data.CommitteeIndex)
	if err != nil {
		return nil, err
	}
	attestingIndices, err := attestation.AttestingIndices(att.AggregationBits, committee)
	if err != nil {
		return nil, err
	}
	domain, err := signing.Domain(state.Fork(), 0, params.BeaconConfig().DomainBeaconAttester, params.BeaconConfig().ZeroHash[:])
	if err != nil {
		return nil, err
	}

	sigs := make([][]byte, len(attestingIndices))
	var zeroSig [4627]byte
	att.Signatures = [][]byte{zeroSig[:]}

	for i, indice := range attestingIndices {
		hashTreeRoot, err := signing.ComputeSigningRoot(att.Data, domain)
		if err != nil {
			return nil, err
		}
		lsig1, err := privKeys[indice].Sign(hashTreeRoot[:])
		if err != nil {
			return nil, err
		}
		sigs[i] = lsig1.Marshal()
	}

	att.Signatures = sigs

	return att, nil
}

func TestSubmitAggregateAndProof_PreferOwnAttestation(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	c := params.MinimalSpecConfig().Copy()
	c.TargetAggregatorsPerCommittee = 8
	params.OverrideBeaconConfig(c)

	ctx := context.Background()

	// This test creates 3 attestations. 0 and 2 have the same attestation data and can be
	// aggregated. 1 has the validator's signature making this request and that is the expected
	// attestation to sign, even though the aggregated 0&2 would have more aggregated bits.
	beaconState, privKeys := util.DeterministicGenesisStateZond(t, 64)
	att0, err := generateAtt(beaconState, 0, privKeys)
	require.NoError(t, err)
	att0.Data.BeaconBlockRoot = bytesutil.PadTo([]byte("foo"), fieldparams.RootLength)
	att0.AggregationBits = bitfield.Bitlist{0b11100}
	att1, err := generateAtt(beaconState, 0, privKeys)
	require.NoError(t, err)
	att1.Data.BeaconBlockRoot = bytesutil.PadTo([]byte("bar"), fieldparams.RootLength)
	att1.AggregationBits = bitfield.Bitlist{0b11001}
	att2, err := generateAtt(beaconState, 2, privKeys)
	require.NoError(t, err)
	att2.Data.BeaconBlockRoot = bytesutil.PadTo([]byte("foo"), fieldparams.RootLength)
	att2.AggregationBits = bitfield.Bitlist{0b11110}

	err = beaconState.SetSlot(beaconState.Slot() + params.BeaconConfig().MinAttestationInclusionDelay)
	require.NoError(t, err)

	aggregatorServer := &Server{
		HeadFetcher:           &mock.ChainService{State: beaconState},
		SyncChecker:           &mockSync.Sync{IsSyncing: false},
		AttPool:               attestations.NewPool(),
		P2P:                   &mockp2p.MockBroadcaster{},
		TimeFetcher:           &mock.ChainService{Genesis: time.Now()},
		OptimisticModeFetcher: &mock.ChainService{Optimistic: false},
	}

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte{'B'})
	require.NoError(t, err)
	// The aggregator is the first member of committee (slot 0, index 1), so its
	// bit is position 0, which only att1 sets.
	committee, err := helpers.BeaconCommitteeFromState(ctx, beaconState, 0, 1)
	require.NoError(t, err)
	pubKey := privKeys[committee[0]].PublicKey().Marshal()
	req := &qrysmpb.AggregateSelectionRequest{CommitteeIndex: 1, SlotSignature: sig.Marshal(), PublicKey: pubKey}

	err = aggregatorServer.AttPool.SaveAggregatedAttestations([]*qrysmpb.Attestation{
		att0,
		att1,
		att2,
	})
	require.NoError(t, err)

	res, err := aggregatorServer.SubmitAggregateSelectionProof(ctx, req)
	require.NoError(t, err)
	assert.DeepSSZEqual(t, att1, res.AggregateAndProof.Aggregate, "Did not receive wanted attestation")
}

func TestSubmitAggregateAndProof_SelectsMostBitsWhenOwnAttestationNotPresent(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	c := params.MinimalSpecConfig().Copy()
	c.TargetAggregatorsPerCommittee = 8
	params.OverrideBeaconConfig(c)

	ctx := context.Background()

	// This test creates two distinct attestations, neither of which contain the validator's index,
	// index 0. This test should choose the most bits attestation, att1.
	beaconState, privKeys := util.DeterministicGenesisStateZond(t, 64)
	att0, err := generateAtt(beaconState, 0, privKeys)
	require.NoError(t, err)
	att0.Data.BeaconBlockRoot = bytesutil.PadTo([]byte("foo"), fieldparams.RootLength)
	att0.AggregationBits = bitfield.Bitlist{0b11100}
	att1, err := generateAtt(beaconState, 2, privKeys)
	require.NoError(t, err)
	att1.Data.BeaconBlockRoot = bytesutil.PadTo([]byte("bar"), fieldparams.RootLength)
	att1.AggregationBits = bitfield.Bitlist{0b11110}

	err = beaconState.SetSlot(beaconState.Slot() + params.BeaconConfig().MinAttestationInclusionDelay)
	require.NoError(t, err)

	aggregatorServer := &Server{
		HeadFetcher:           &mock.ChainService{State: beaconState},
		SyncChecker:           &mockSync.Sync{IsSyncing: false},
		AttPool:               attestations.NewPool(),
		P2P:                   &mockp2p.MockBroadcaster{},
		TimeFetcher:           &mock.ChainService{Genesis: time.Now()},
		OptimisticModeFetcher: &mock.ChainService{Optimistic: false},
	}

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte{'B'})
	require.NoError(t, err)
	v, err := beaconState.ValidatorAtIndex(1)
	require.NoError(t, err)
	pubKey := v.PublicKey
	req := &qrysmpb.AggregateSelectionRequest{CommitteeIndex: 1, SlotSignature: sig.Marshal(), PublicKey: pubKey}

	err = aggregatorServer.AttPool.SaveAggregatedAttestations([]*qrysmpb.Attestation{
		att0,
		att1,
	})
	require.NoError(t, err)

	res, err := aggregatorServer.SubmitAggregateSelectionProof(ctx, req)
	require.NoError(t, err)
	assert.DeepSSZEqual(t, att1, res.AggregateAndProof.Aggregate, "Did not receive wanted attestation")
}

// The pool also holds the attestations of other branches. On a branch that split off before the previous
// epoch, the same slot and committee index belong to other validators.
func TestSubmitAggregateAndProof_AttestationsOfAnotherBranch(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	c := params.MinimalSpecConfig().Copy()
	c.TargetAggregatorsPerCommittee = 8
	params.OverrideBeaconConfig(c)
	ctx := context.Background()

	// The committees of epoch 3 follow from the chain up to the last slot of epoch 1.
	epochStart := 3 * c.SlotsPerEpoch
	split := 2*c.SlotsPerEpoch - 1
	var (
		base        = [64]byte{'b'}
		ownSplit    = [64]byte{'o', 1}
		ownPrevious = [64]byte{'o', 2}
		ownHead     = [64]byte{'o', 3}
		late        = [64]byte{'l'}
		other       = [64]byte{'x'}
		otherEmpty  = [64]byte{'e'}
	)
	chain := &mock.ChainService{ForkChoiceStore: doublylinkedtree.New()}
	for _, b := range []struct {
		root, parent [64]byte
		slot         primitives.Slot
	}{
		{base, [64]byte{}, split - 1},
		{ownSplit, base, split},
		{ownPrevious, ownSplit, epochStart - 1},
		{ownHead, ownPrevious, epochStart},
		{late, ownSplit, split + 1},   // split off after epoch 1: the committees of the head
		{other, base, split},          // split off in the last slot of epoch 1
		{otherEmpty, base, split + 1}, // has no block in the last slot of epoch 1
	} {
		checkpoint := &qrysmpb.Checkpoint{Root: params.BeaconConfig().ZeroHash[:]}
		st, blk, err := createState(b.slot, b.root, b.parent, params.BeaconConfig().ZeroHash, checkpoint, checkpoint)
		require.NoError(t, err)
		require.NoError(t, chain.InsertNode(ctx, st, blk))
	}

	headState, privKeys := util.DeterministicGenesisStateZond(t, 64)
	require.NoError(t, headState.SetSlot(epochStart))
	committee, err := helpers.BeaconCommitteeFromState(ctx, headState, epochStart, 1)
	require.NoError(t, err)
	require.Equal(t, 4, len(committee))

	// The aggregator has the lowest bit, the highest one marks the length.
	vote := func(target [64]byte, bits byte) *qrysmpb.Attestation {
		return util.HydrateAttestation(&qrysmpb.Attestation{
			Data: &qrysmpb.AttestationData{
				Slot:            epochStart,
				CommitteeIndex:  1,
				BeaconBlockRoot: target[:],
				Target:          &qrysmpb.Checkpoint{Epoch: 3, Root: target[:]},
			},
			AggregationBits: bitfield.Bitlist{bits},
		})
	}
	tests := []struct {
		name string
		pool []*qrysmpb.Attestation
		want *qrysmpb.Attestation
	}{
		{
			name: "vote at the same position",
			pool: []*qrysmpb.Attestation{vote(other, 0b10001), vote(ownHead, 0b10001)},
			want: vote(ownHead, 0b10001),
		},
		{
			name: "aggregate next to our single vote",
			pool: []*qrysmpb.Attestation{vote(other, 0b11110), vote(ownHead, 0b10001)},
			want: vote(ownHead, 0b10001),
		},
		{
			name: "larger aggregate next to our aggregate",
			pool: []*qrysmpb.Attestation{vote(otherEmpty, 0b11111), vote(ownHead, 0b10011)},
			want: vote(ownHead, 0b10011),
		},
		{
			name: "only votes of the other branches",
			pool: []*qrysmpb.Attestation{vote(other, 0b11111), vote(otherEmpty, 0b10001)},
		},
		{
			name: "target from before the first block of the epoch",
			pool: []*qrysmpb.Attestation{vote(ownPrevious, 0b10011), vote(other, 0b11111)},
			want: vote(ownPrevious, 0b10011),
		},
		{
			name: "branch with the committees of the head",
			pool: []*qrysmpb.Attestation{vote(late, 0b10011), vote(other, 0b11111)},
			want: vote(late, 0b10011),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := &Server{
				HeadFetcher:           &mock.ChainService{State: headState, Root: ownHead[:]},
				ForkchoiceFetcher:     chain,
				SyncChecker:           &mockSync.Sync{IsSyncing: false},
				AttPool:               attestations.NewPool(),
				OptimisticModeFetcher: &mock.ChainService{Optimistic: false},
			}
			for _, att := range tt.pool {
				if helpers.IsAggregated(att) {
					require.NoError(t, server.AttPool.SaveAggregatedAttestation(att))
				} else {
					require.NoError(t, server.AttPool.SaveUnaggregatedAttestation(att))
				}
			}
			req := &qrysmpb.AggregateSelectionRequest{Slot: epochStart, CommitteeIndex: 1, PublicKey: privKeys[committee[0]].PublicKey().Marshal()}
			// The pool has no fixed order.
			for range 30 {
				res, err := server.SubmitAggregateSelectionProof(ctx, req)
				if tt.want == nil {
					require.ErrorContains(t, "Could not find attestation for slot and committee in pool", err)
					continue
				}
				require.NoError(t, err)
				require.DeepSSZEqual(t, tt.want, res.AggregateAndProof.Aggregate)
			}
		})
	}
}

func TestSubmitSignedAggregateSelectionProof_ZeroHashesSignatures(t *testing.T) {
	aggregatorServer := &Server{
		TimeFetcher: &mock.ChainService{Genesis: time.Now()},
	}
	req := &qrysmpb.SignedAggregateSubmitRequest{
		SignedAggregateAndProof: &qrysmpb.SignedAggregateAttestationAndProof{
			Signature: make([]byte, field_params.MLDSA87SignatureLength),
			Message: &qrysmpb.AggregateAttestationAndProof{
				Aggregate: &qrysmpb.Attestation{
					Data: &qrysmpb.AttestationData{},
				},
			},
		},
	}
	_, err := aggregatorServer.SubmitSignedAggregateSelectionProof(context.Background(), req)
	require.ErrorContains(t, "signed signatures can't be zero hashes", err)

	req = &qrysmpb.SignedAggregateSubmitRequest{
		SignedAggregateAndProof: &qrysmpb.SignedAggregateAttestationAndProof{
			Signature: []byte{'a'},
			Message: &qrysmpb.AggregateAttestationAndProof{
				Aggregate: &qrysmpb.Attestation{
					Data: &qrysmpb.AttestationData{},
				},
				SelectionProof: make([]byte, field_params.MLDSA87SignatureLength),
			},
		},
	}
	_, err = aggregatorServer.SubmitSignedAggregateSelectionProof(context.Background(), req)
	require.ErrorContains(t, "signed signatures can't be zero hashes", err)
}

func TestSubmitSignedAggregateSelectionProof_InvalidSlot(t *testing.T) {
	c := &mock.ChainService{Genesis: time.Now()}
	aggregatorServer := &Server{
		CoreService: &core.Service{
			GenesisTimeFetcher: c,
		},
	}
	req := &qrysmpb.SignedAggregateSubmitRequest{
		SignedAggregateAndProof: &qrysmpb.SignedAggregateAttestationAndProof{
			Signature: []byte{'a'},
			Message: &qrysmpb.AggregateAttestationAndProof{
				SelectionProof: []byte{'a'},
				Aggregate: &qrysmpb.Attestation{
					Data: &qrysmpb.AttestationData{Slot: 1000},
				},
			},
		},
	}
	_, err := aggregatorServer.SubmitSignedAggregateSelectionProof(context.Background(), req)
	require.ErrorContains(t, "attestation slot is no longer valid from current time", err)
}
