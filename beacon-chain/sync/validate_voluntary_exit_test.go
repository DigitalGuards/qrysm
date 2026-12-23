package sync

import (
	"bytes"
	"context"
	"crypto/rand"
	"reflect"
	"testing"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	pubsubpb "github.com/libp2p/go-libp2p-pubsub/pb"
	mock "github.com/theQRL/qrysm/beacon-chain/blockchain/testing"
	"github.com/theQRL/qrysm/beacon-chain/core/blocks"
	"github.com/theQRL/qrysm/beacon-chain/core/feed"
	opfeed "github.com/theQRL/qrysm/beacon-chain/core/feed/operation"
	"github.com/theQRL/qrysm/beacon-chain/core/signing"
	coreTime "github.com/theQRL/qrysm/beacon-chain/core/time"
	"github.com/theQRL/qrysm/beacon-chain/p2p"
	p2ptest "github.com/theQRL/qrysm/beacon-chain/p2p/testing"
	"github.com/theQRL/qrysm/beacon-chain/startup"
	"github.com/theQRL/qrysm/beacon-chain/state"
	state_native "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	mockSync "github.com/theQRL/qrysm/beacon-chain/sync/initial-sync/testing"
	lruwrpr "github.com/theQRL/qrysm/cache/lru"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/crypto/ml_dsa_87"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/time/slots"
)

func setupValidExit(t *testing.T) (*qrysmpb.SignedVoluntaryExit, state.BeaconState) {
	exit := &qrysmpb.SignedVoluntaryExit{
		Exit: &qrysmpb.VoluntaryExit{
			ValidatorIndex: 0,
			Epoch:          1 + params.BeaconConfig().ShardCommitteePeriod,
		},
	}
	registry := []*qrysmpb.Validator{
		{
			ExitEpoch:       params.BeaconConfig().FarFutureEpoch,
			ActivationEpoch: 0,
		},
	}
	st, err := state_native.InitializeFromProtoZond(&qrysmpb.BeaconStateZond{
		Validators: registry,
		Fork: &qrysmpb.Fork{
			CurrentVersion:  params.BeaconConfig().GenesisForkVersion,
			PreviousVersion: params.BeaconConfig().GenesisForkVersion,
		},
		Slot: params.BeaconConfig().SlotsPerEpoch * 5,
	})
	require.NoError(t, err)
	err = st.SetSlot(st.Slot() + params.BeaconConfig().SlotsPerEpoch.Mul(uint64(params.BeaconConfig().ShardCommitteePeriod)))
	require.NoError(t, err)

	priv, err := ml_dsa_87.RandKey()
	require.NoError(t, err)
	exit.Signature, err = signing.ComputeDomainAndSign(st, coreTime.CurrentEpoch(st), exit.Exit, params.BeaconConfig().DomainVoluntaryExit, priv)
	require.NoError(t, err)

	val, err := st.ValidatorAtIndex(0)
	require.NoError(t, err)
	val.PublicKey = priv.PublicKey().Marshal()
	require.NoError(t, st.UpdateValidatorAtIndex(0, val))

	b := make([]byte, 64)
	_, err = rand.Read(b)
	require.NoError(t, err)

	return exit, st
}

// nowAtSlot returns a clock source fixed at the start of the given slot.
func nowAtSlot(genesis time.Time, slot primitives.Slot) startup.Nower {
	now := genesis.Add(time.Duration(uint64(slot)*params.BeaconConfig().SecondsPerSlot) * time.Second)
	return func() time.Time { return now }
}

func TestValidateVoluntaryExit_ValidExit(t *testing.T) {
	p := p2ptest.NewTestP2P(t)
	ctx := context.Background()

	exit, s := setupValidExit(t)

	gt := time.Now()
	r := &Service{
		cfg: &config{
			p2p: p,
			chain: &mock.ChainService{
				State:   s,
				Genesis: gt,
			},
			clock:             startup.NewClock(gt, [64]byte{}, startup.WithNower(nowAtSlot(gt, s.Slot()))),
			initialSync:       &mockSync.Sync{IsSyncing: false},
			operationNotifier: (&mock.ChainService{}).OperationNotifier(),
		},
		seenExitCache: lruwrpr.New(10),
	}

	buf := new(bytes.Buffer)
	_, err := p.Encoding().EncodeGossip(buf, exit)
	require.NoError(t, err)
	topic := p2p.GossipTypeMapping[reflect.TypeFor[*qrysmpb.SignedVoluntaryExit]()]
	d, err := r.currentForkDigest()
	assert.NoError(t, err)
	topic = r.addDigestToTopic(topic, d)
	m := &pubsub.Message{
		Message: &pubsubpb.Message{
			Data:  buf.Bytes(),
			Topic: &topic,
		},
	}

	// Subscribe to operation notifications.
	opChannel := make(chan *feed.Event, 1)
	opSub := r.cfg.operationNotifier.OperationFeed().Subscribe(opChannel)
	defer opSub.Unsubscribe()

	res, err := r.validateVoluntaryExit(ctx, "", m)
	assert.NoError(t, err)
	valid := res == pubsub.ValidationAccept
	assert.Equal(t, true, valid, "Failed validation")
	assert.NotNil(t, m.ValidatorData, "Decoded message was not set on the message validator data")

	// Ensure the state notification was broadcast.
	notificationFound := false
	for !notificationFound {
		select {
		case event := <-opChannel:
			if event.Type == opfeed.ExitReceived {
				notificationFound = true
				_, ok := event.Data.(*opfeed.ExitReceivedData)
				assert.Equal(t, true, ok, "Entity is not of type *opfeed.ExitReceivedData")
			}
		case <-opSub.Err():
			t.Error("Subscription to state notifier failed")
			return
		}
	}
}

func TestValidateVoluntaryExit_InvalidExitSlot(t *testing.T) {
	p := p2ptest.NewTestP2P(t)
	ctx := context.Background()

	exit, s := setupValidExit(t)
	// The wall clock is at the slot of the exit, the head state is not.
	gt := time.Now()
	clock := startup.NewClock(gt, [64]byte{}, startup.WithNower(nowAtSlot(gt, s.Slot())))
	// Set state slot to 1 to cause exit object fail to verify.
	require.NoError(t, s.SetSlot(1))
	r := &Service{
		cfg: &config{
			p2p: p,
			chain: &mock.ChainService{
				State: s,
			},
			clock:       clock,
			initialSync: &mockSync.Sync{IsSyncing: false},
		},
		seenExitCache: lruwrpr.New(10),
	}

	buf := new(bytes.Buffer)
	_, err := p.Encoding().EncodeGossip(buf, exit)
	require.NoError(t, err)
	topic := p2p.GossipTypeMapping[reflect.TypeFor[*qrysmpb.SignedVoluntaryExit]()]
	m := &pubsub.Message{
		Message: &pubsubpb.Message{
			Data:  buf.Bytes(),
			Topic: &topic,
		},
	}
	res, err := r.validateVoluntaryExit(ctx, "", m)
	_ = err
	valid := res == pubsub.ValidationAccept
	assert.Equal(t, false, valid, "passed validation")
}

func TestValidateVoluntaryExit_ValidExit_Syncing(t *testing.T) {
	p := p2ptest.NewTestP2P(t)
	ctx := context.Background()

	exit, s := setupValidExit(t)

	r := &Service{
		cfg: &config{
			p2p: p,
			chain: &mock.ChainService{
				State: s,
			},
			initialSync: &mockSync.Sync{IsSyncing: true},
		},
	}
	buf := new(bytes.Buffer)
	_, err := p.Encoding().EncodeGossip(buf, exit)
	require.NoError(t, err)
	topic := p2p.GossipTypeMapping[reflect.TypeFor[*qrysmpb.SignedVoluntaryExit]()]
	m := &pubsub.Message{
		Message: &pubsubpb.Message{
			Data:  buf.Bytes(),
			Topic: &topic,
		},
	}
	res, err := r.validateVoluntaryExit(ctx, "", m)
	_ = err
	valid := res == pubsub.ValidationAccept
	assert.Equal(t, false, valid, "Validation should have failed")
}

func TestValidateVoluntaryExit_IgnoreAndReject(t *testing.T) {
	genesis := time.Now().Truncate(time.Second)
	slotStart := func(slot primitives.Slot) time.Time {
		return nowAtSlot(genesis, slot)()
	}
	// validate runs gossip validation with the wall clock at now.
	validate := func(t *testing.T, exit *qrysmpb.SignedVoluntaryExit, s state.BeaconState, now time.Time) (pubsub.ValidationResult, error) {
		p := p2ptest.NewTestP2P(t)
		chain := &mock.ChainService{State: s}
		r := &Service{
			cfg: &config{
				p2p:               p,
				chain:             chain,
				clock:             startup.NewClock(genesis, [64]byte{}, startup.WithNower(func() time.Time { return now })),
				initialSync:       &mockSync.Sync{IsSyncing: false},
				operationNotifier: chain.OperationNotifier(),
			},
			seenExitCache: lruwrpr.New(10),
		}
		buf := new(bytes.Buffer)
		_, err := p.Encoding().EncodeGossip(buf, exit)
		require.NoError(t, err)
		d, err := r.currentForkDigest()
		require.NoError(t, err)
		topic := r.addDigestToTopic(p2p.GossipTypeMapping[reflect.TypeFor[*qrysmpb.SignedVoluntaryExit]()], d)
		m := &pubsub.Message{Message: &pubsubpb.Message{Data: buf.Bytes(), Topic: &topic}}
		return r.validateVoluntaryExit(context.Background(), "", m)
	}

	t.Run("already initiated exit is ignored", func(t *testing.T) {
		exit, s := setupValidExit(t)
		val, err := s.ValidatorAtIndex(0)
		require.NoError(t, err)
		// Exit epoch in the past, so the validator is also inactive. The spec checks exit_epoch first.
		val.ExitEpoch = 10
		require.NoError(t, s.UpdateValidatorAtIndex(0, val))
		res, err := validate(t, exit, s, slotStart(s.Slot()))
		require.ErrorContains(t, blocks.ValidatorAlreadyExitedMsg, err)
		require.Equal(t, pubsub.ValidationIgnore, res)
	})

	t.Run("exit epoch after the wall clock epoch is ignored", func(t *testing.T) {
		exit, s := setupValidExit(t)
		exit.Exit.Epoch = coreTime.CurrentEpoch(s) + 1
		res, err := validate(t, exit, s, slotStart(s.Slot()))
		require.ErrorContains(t, "is in the future", err)
		require.Equal(t, pubsub.ValidationIgnore, res)
	})

	t.Run("exit epoch after the head state epoch is accepted", func(t *testing.T) {
		exit, s := setupValidExit(t)
		// The head state is in the epoch before the exit epoch, but the wall clock is already in the exit epoch.
		headSlot, err := slots.EpochStart(exit.Exit.Epoch - 1)
		require.NoError(t, err)
		require.NoError(t, s.SetSlot(headSlot))
		exitSlot, err := slots.EpochStart(exit.Exit.Epoch)
		require.NoError(t, err)
		res, err := validate(t, exit, s, slotStart(exitSlot))
		require.NoError(t, err)
		require.Equal(t, pubsub.ValidationAccept, res)
	})

	t.Run("exit in the first epoch the validator may leave is accepted", func(t *testing.T) {
		// The head state is still in the epoch before, where the validator was one epoch short.
		exit, s := setupValidExit(t)
		val, err := s.ValidatorAtIndex(0)
		require.NoError(t, err)
		val.ActivationEpoch = exit.Exit.Epoch - params.BeaconConfig().ShardCommitteePeriod
		require.NoError(t, s.UpdateValidatorAtIndex(0, val))
		headSlot, err := slots.EpochStart(exit.Exit.Epoch - 1)
		require.NoError(t, err)
		require.NoError(t, s.SetSlot(headSlot))
		exitSlot, err := slots.EpochStart(exit.Exit.Epoch)
		require.NoError(t, err)
		res, err := validate(t, exit, s, slotStart(exitSlot))
		require.NoError(t, err)
		require.Equal(t, pubsub.ValidationAccept, res)

		// One epoch earlier the validator may not leave yet.
		exit.Exit.Epoch--
		res, err = validate(t, exit, s, slotStart(headSlot))
		require.ErrorContains(t, blocks.ValidatorCannotExitYetMsg, err)
		require.Equal(t, pubsub.ValidationReject, res)
	})

	t.Run("exit epoch within the clock disparity is accepted", func(t *testing.T) {
		exit, s := setupValidExit(t)
		headSlot, err := slots.EpochStart(exit.Exit.Epoch - 1)
		require.NoError(t, err)
		require.NoError(t, s.SetSlot(headSlot))
		exitSlot, err := slots.EpochStart(exit.Exit.Epoch)
		require.NoError(t, err)
		// The wall clock is still in the epoch before the exit epoch, but within MAXIMUM_GOSSIP_CLOCK_DISPARITY of it.
		now := slotStart(exitSlot).Add(-params.BeaconNetworkConfig().MaximumGossipClockDisparity / 2)
		res, err := validate(t, exit, s, now)
		require.NoError(t, err)
		require.Equal(t, pubsub.ValidationAccept, res)
	})

	t.Run("bad signature is rejected", func(t *testing.T) {
		exit, s := setupValidExit(t)
		priv, err := ml_dsa_87.RandKey()
		require.NoError(t, err)
		sig, err := priv.Sign([]byte("wrong"))
		require.NoError(t, err)
		exit.Signature = sig.Marshal()
		res, err := validate(t, exit, s, slotStart(s.Slot()))
		require.ErrorIs(t, err, signing.ErrSigFailedToVerify)
		require.Equal(t, pubsub.ValidationReject, res)
	})
}
