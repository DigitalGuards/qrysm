package attestations

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/theQRL/go-bitfield"
	"github.com/theQRL/qrysm/config/features"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/crypto/ml_dsa_87"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	attaggregation "github.com/theQRL/qrysm/proto/qrysm/v1alpha1/attestation/aggregation/attestations"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
	"google.golang.org/protobuf/proto"
)

func TestAggregateIntervals(t *testing.T) {
	defaults := [3]time.Duration{7000 * time.Millisecond, 9500 * time.Millisecond, 11800 * time.Millisecond}
	tests := []struct {
		secondsPerSlot uint64
		want           [3]time.Duration
	}{
		{secondsPerSlot: 5, want: [3]time.Duration{1750 * time.Millisecond, 2375 * time.Millisecond, 2950 * time.Millisecond}},
		{secondsPerSlot: 6, want: [3]time.Duration{3500 * time.Millisecond, 4750 * time.Millisecond, 5900 * time.Millisecond}},
		{secondsPerSlot: 12, want: defaults},
		{secondsPerSlot: 60, want: [3]time.Duration{35 * time.Second, 47500 * time.Millisecond, 59 * time.Second}},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%d seconds", tc.secondsPerSlot), func(t *testing.T) {
			assert.Equal(t, tc.want, aggregateIntervals(defaults, tc.secondsPerSlot))
		})
	}

	// Attestations are due after a third of the slot, aggregates after two thirds.
	cfg := params.MainnetConfig()
	third := time.Duration(cfg.SecondsPerSlot) * time.Second / time.Duration(cfg.IntervalsPerSlot)
	first := aggregateIntervals(defaults, cfg.SecondsPerSlot)[0]
	assert.Equal(t, true, first > third, "attestations are aggregated before they are due")
	assert.Equal(t, true, first < 2*third, "attestations are aggregated after aggregates are due")
}

func TestBatchAttestations_Multiple(t *testing.T) {
	resetFn := features.InitWithReset(&features.Flags{
		AggregateParallel: true,
	})
	defer resetFn()

	s, err := NewService(context.Background(), &Config{Pool: NewPool()})
	require.NoError(t, err)

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte("dummy_test_data"))
	require.NoError(t, err)
	var mockRoot [64]byte

	unaggregatedAtts := []*qrysmpb.Attestation{
		{Data: &qrysmpb.AttestationData{
			Slot:            2,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b100100}, Signatures: [][]byte{sig.Marshal()}},
		{Data: &qrysmpb.AttestationData{
			Slot:            1,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b101000}, Signatures: [][]byte{sig.Marshal()}},
		{Data: &qrysmpb.AttestationData{
			Slot:            0,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b100010}, Signatures: [][]byte{sig.Marshal()}},
	}
	aggregatedAtts := []*qrysmpb.Attestation{
		{Data: &qrysmpb.AttestationData{
			Slot:            2,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b111000}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}},
		{Data: &qrysmpb.AttestationData{
			Slot:            1,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b100011}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}},
		{Data: &qrysmpb.AttestationData{
			Slot:            0,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b110001}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}},
	}
	blockAtts := []*qrysmpb.Attestation{
		{Data: &qrysmpb.AttestationData{
			Slot:            2,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b100001}, Signatures: [][]byte{sig.Marshal()}},
		{Data: &qrysmpb.AttestationData{
			Slot:            1,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b100100}, Signatures: [][]byte{sig.Marshal()}},
		{Data: &qrysmpb.AttestationData{
			Slot:            0,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b100100}, Signatures: [][]byte{sig.Marshal()}},
		{Data: &qrysmpb.AttestationData{
			Slot:            2,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b111000}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}}, // Duplicated
		{Data: &qrysmpb.AttestationData{
			Slot:            1,
			BeaconBlockRoot: mockRoot[:],
			Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
			Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]}}, AggregationBits: bitfield.Bitlist{0b100011}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}}, // Duplicated
	}
	require.NoError(t, s.cfg.Pool.SaveUnaggregatedAttestations(unaggregatedAtts))
	require.NoError(t, s.cfg.Pool.SaveAggregatedAttestations(aggregatedAtts))
	for _, att := range blockAtts {
		require.NoError(t, s.cfg.Pool.SaveBlockAttestation(att))
	}
	require.NoError(t, s.batchForkChoiceAtts(context.Background()))

	// The single unaggregated vote at each slot stays unaggregated. Only
	// gossip aggregates enter this queue; included participants remain separate.
	wanted := aggregatedAtts
	require.NoError(t, s.cfg.Pool.AggregateUnaggregatedAttestations(context.Background()))
	received := s.cfg.Pool.ForkchoiceAttestations()

	sort.Slice(received, func(i, j int) bool {
		return received[i].Data.Slot < received[j].Data.Slot
	})
	sort.Slice(wanted, func(i, j int) bool {
		return wanted[i].Data.Slot < wanted[j].Data.Slot
	})

	assert.DeepSSZEqual(t, wanted, received)
	require.Equal(t, len(blockAtts), len(s.cfg.Pool.BlockAttestations()), "included votes keep their own retry queue")
}

func TestBatchAttestations_Single(t *testing.T) {
	s, err := NewService(context.Background(), &Config{Pool: NewPool()})
	require.NoError(t, err)

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte("dummy_test_data"))
	require.NoError(t, err)
	var mockRoot [64]byte
	d := &qrysmpb.AttestationData{
		BeaconBlockRoot: mockRoot[:],
		Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
		Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
	}

	unaggregatedAtts := []*qrysmpb.Attestation{
		{Data: d, AggregationBits: bitfield.Bitlist{0b101000}, Signatures: [][]byte{sig.Marshal()}},
		{Data: d, AggregationBits: bitfield.Bitlist{0b100100}, Signatures: [][]byte{sig.Marshal()}},
	}
	aggregatedAtts := []*qrysmpb.Attestation{
		{Data: d, AggregationBits: bitfield.Bitlist{0b101100}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}},
		{Data: d, AggregationBits: bitfield.Bitlist{0b110010}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}},
	}
	blockAtts := []*qrysmpb.Attestation{
		{Data: d, AggregationBits: bitfield.Bitlist{0b110010}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}},
		{Data: d, AggregationBits: bitfield.Bitlist{0b100010}, Signatures: [][]byte{sig.Marshal()}},
		{Data: d, AggregationBits: bitfield.Bitlist{0b110010}, Signatures: [][]byte{sig.Marshal(), sig.Marshal()}}, // Duplicated
	}
	require.NoError(t, s.cfg.Pool.SaveUnaggregatedAttestations(unaggregatedAtts))
	require.NoError(t, s.cfg.Pool.SaveAggregatedAttestations(aggregatedAtts))

	for _, att := range blockAtts {
		require.NoError(t, s.cfg.Pool.SaveBlockAttestation(att))
	}
	pending := s.cfg.Pool.BlockAttestations()
	require.NoError(t, s.batchForkChoiceAtts(context.Background()))

	// Both unaggregated participants are already in the first gossip aggregate.
	wanted, err := attaggregation.Aggregate(aggregatedAtts)
	require.NoError(t, err)

	got := s.cfg.Pool.ForkchoiceAttestations()
	assert.DeepEqual(t, wanted, got)
	require.DeepSSZEqual(t, pending, s.cfg.Pool.BlockAttestations())
}

func TestAggregateAndSaveForkChoiceAtts_Single(t *testing.T) {
	s, err := NewService(context.Background(), &Config{Pool: NewPool()})
	require.NoError(t, err)

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	sig, err := priv.Sign([]byte("dummy_test_data"))
	require.NoError(t, err)
	var mockRoot [64]byte
	d := &qrysmpb.AttestationData{
		BeaconBlockRoot: mockRoot[:],
		Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
		Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
	}

	atts := []*qrysmpb.Attestation{
		{Data: d, AggregationBits: bitfield.Bitlist{0b101}, Signatures: [][]byte{sig.Marshal()}},
		{Data: d, AggregationBits: bitfield.Bitlist{0b110}, Signatures: [][]byte{sig.Marshal()}}}
	require.NoError(t, s.aggregateAndSaveForkChoiceAtts(atts))

	wanted, err := attaggregation.Aggregate(atts)
	require.NoError(t, err)
	assert.DeepEqual(t, wanted, s.cfg.Pool.ForkchoiceAttestations())
}

func TestAggregateAndSaveForkChoiceAtts_Multiple(t *testing.T) {
	s, err := NewService(context.Background(), &Config{Pool: NewPool()})
	require.NoError(t, err)

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	lsig1, err := priv.Sign([]byte("dummy_test_data"))
	require.NoError(t, err)
	sig := lsig1.Marshal()
	var mockRoot [64]byte
	d := &qrysmpb.AttestationData{
		BeaconBlockRoot: mockRoot[:],
		Source:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
		Target:          &qrysmpb.Checkpoint{Root: mockRoot[:]},
	}
	d1, ok := proto.Clone(d).(*qrysmpb.AttestationData)
	require.Equal(t, true, ok, "Entity is not of type *qrysmpb.AttestationData")
	d1.Slot = 1
	d2, ok := proto.Clone(d).(*qrysmpb.AttestationData)
	require.Equal(t, true, ok, "Entity is not of type *qrysmpb.AttestationData")
	d2.Slot = 2

	atts1 := []*qrysmpb.Attestation{
		{Data: d, AggregationBits: bitfield.Bitlist{0b101}, Signatures: [][]byte{sig}},
		{Data: d, AggregationBits: bitfield.Bitlist{0b110}, Signatures: [][]byte{sig}},
	}
	require.NoError(t, s.aggregateAndSaveForkChoiceAtts(atts1))
	atts2 := []*qrysmpb.Attestation{
		{Data: d1, AggregationBits: bitfield.Bitlist{0b10110}, Signatures: [][]byte{sig, sig}},
		{Data: d1, AggregationBits: bitfield.Bitlist{0b11100}, Signatures: [][]byte{sig, sig}},
		{Data: d1, AggregationBits: bitfield.Bitlist{0b11000}, Signatures: [][]byte{sig}},
	}
	require.NoError(t, s.aggregateAndSaveForkChoiceAtts(atts2))
	att3 := []*qrysmpb.Attestation{
		{Data: d2, AggregationBits: bitfield.Bitlist{0b1100}, Signatures: [][]byte{sig}},
	}
	require.NoError(t, s.aggregateAndSaveForkChoiceAtts(att3))

	wanted, err := attaggregation.Aggregate(atts1)
	require.NoError(t, err)
	aggregated, err := attaggregation.Aggregate(atts2)
	require.NoError(t, err)

	wanted = append(wanted, aggregated...)
	wanted = append(wanted, att3...)

	received := s.cfg.Pool.ForkchoiceAttestations()
	// Aggregation order within a slot is not deterministic; sort both sides
	// by (slot, aggregation bits) before comparing.
	sortAtts := func(atts []*qrysmpb.Attestation) {
		sort.Slice(atts, func(i, j int) bool {
			if atts[i].Data.Slot != atts[j].Data.Slot {
				return atts[i].Data.Slot < atts[j].Data.Slot
			}
			return bytes.Compare(atts[i].AggregationBits, atts[j].AggregationBits) < 0
		})
	}
	sortAtts(wanted)
	sortAtts(received)
	require.Equal(t, len(wanted), len(received))
	for i, a := range wanted {
		assert.Equal(t, true, proto.Equal(a, received[i]))
	}
}

func TestSeenAttestations_PresentInCache(t *testing.T) {
	s, err := NewService(context.Background(), &Config{Pool: NewPool()})
	require.NoError(t, err)

	ad1 := util.HydrateAttestationData(&qrysmpb.AttestationData{})
	att1 := &qrysmpb.Attestation{Data: ad1, Signatures: [][]byte{{'A'}}, AggregationBits: bitfield.Bitlist{0x13} /* 0b00010011 */}
	got, err := s.seen(att1)
	require.NoError(t, err)
	assert.Equal(t, false, got)

	att2 := &qrysmpb.Attestation{Data: ad1, Signatures: [][]byte{{'A'}}, AggregationBits: bitfield.Bitlist{0x17} /* 0b00010111 */}
	got, err = s.seen(att2)
	require.NoError(t, err)
	assert.Equal(t, false, got)

	att3 := &qrysmpb.Attestation{Data: ad1, Signatures: [][]byte{{'A'}}, AggregationBits: bitfield.Bitlist{0x17} /* 0b00010111 */}
	got, err = s.seen(att3)
	require.NoError(t, err)
	assert.Equal(t, true, got)
}

func TestService_seen(t *testing.T) {
	ad1 := util.HydrateAttestationData(&qrysmpb.AttestationData{Slot: 1})

	ad2 := util.HydrateAttestationData(&qrysmpb.AttestationData{Slot: 2})

	// Attestation are checked in order of this list.
	tests := []struct {
		att  *qrysmpb.Attestation
		want bool
	}{
		{
			att: &qrysmpb.Attestation{
				AggregationBits: bitfield.Bitlist{0b11011},
				Data:            ad1,
			},
			want: false,
		},
		{
			att: &qrysmpb.Attestation{
				AggregationBits: bitfield.Bitlist{0b11011},
				Data:            ad1,
			},
			want: true, // Exact same attestation should return true
		},
		{
			att: &qrysmpb.Attestation{
				AggregationBits: bitfield.Bitlist{0b10101},
				Data:            ad1,
			},
			want: false, // Haven't seen the bit at index 2 yet.
		},
		{
			att: &qrysmpb.Attestation{
				AggregationBits: bitfield.Bitlist{0b11111},
				Data:            ad1,
			},
			want: true, // We've full committee at this point.
		},
		{
			att: &qrysmpb.Attestation{
				AggregationBits: bitfield.Bitlist{0b11111},
				Data:            ad2,
			},
			want: false, // Different root is different bitlist.
		},
		{
			att: &qrysmpb.Attestation{
				AggregationBits: bitfield.Bitlist{0b11111001},
				Data:            ad1,
			},
			want: false, // Sanity test that an attestation of different lengths does not panic.
		},
	}

	s, err := NewService(context.Background(), &Config{Pool: NewPool()})
	require.NoError(t, err)

	for i, tt := range tests {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			got, err := s.seen(tt.att)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
