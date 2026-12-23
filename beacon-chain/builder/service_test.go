package builder

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	logTest "github.com/sirupsen/logrus/hooks/test"
	"github.com/theQRL/qrysm/api/client/builder"
	buildertesting "github.com/theQRL/qrysm/api/client/builder/testing"
	blockchainTesting "github.com/theQRL/qrysm/beacon-chain/blockchain/testing"
	dbtesting "github.com/theQRL/qrysm/beacon-chain/db/testing"
	field_params "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

func Test_NewServiceWithBuilder(t *testing.T) {
	s, err := NewService(context.Background(), WithBuilderClient(&buildertesting.MockClient{}))
	require.NoError(t, err)
	assert.Equal(t, true, s.Configured())
}

func Test_NewServiceWithUnresponsiveBuilder(t *testing.T) {
	builderStatusTimeout = 100 * time.Millisecond
	defer func() { builderStatusTimeout = 10 * time.Second }()

	// The listener never accepts: the kernel completes the handshake from the backlog,
	// so the client connects and then waits for a response that never comes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, ln.Close()) }()

	client, err := builder.NewClient("http://" + ln.Addr().String())
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		_, err := NewService(context.Background(), WithBuilderClient(client))
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("NewService is still blocked in the builder status probe")
	}
}

func Test_NewServiceMasksBuilderCredentialsInLog(t *testing.T) {
	hook := logTest.NewGlobal()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := builder.NewClient(strings.Replace(srv.URL, "http://", "http://relayuser:relaysecret@", 1))
	require.NoError(t, err)
	s, err := NewService(context.Background(), WithBuilderClient(client))
	require.NoError(t, err)
	assert.Equal(t, true, s.Configured())

	require.LogsContain(t, hook, "Builder has been configured")
	require.LogsDoNotContain(t, hook, "relaysecret")
	require.LogsDoNotContain(t, hook, "relayuser")
}

func Test_NewServiceWithoutBuilder(t *testing.T) {
	s, err := NewService(context.Background())
	require.NoError(t, err)
	assert.Equal(t, false, s.Configured())
}

func Test_RegisterValidator(t *testing.T) {
	ctx := context.Background()
	db := dbtesting.SetupDB(t)
	headFetcher := &blockchainTesting.ChainService{}
	builder := buildertesting.NewClient()
	s, err := NewService(ctx, WithDatabase(db), WithHeadFetcher(headFetcher), WithBuilderClient(&builder))
	require.NoError(t, err)
	pubkey := bytesutil.ToBytes2592([]byte("pubkey"))
	var feeRecipient [field_params.FeeRecipientLength]byte
	require.NoError(t, s.RegisterValidator(ctx, []*qrysmpb.SignedValidatorRegistrationV1{{Message: &qrysmpb.ValidatorRegistrationV1{Pubkey: pubkey[:], FeeRecipient: feeRecipient[:]}}}))
	assert.Equal(t, true, builder.RegisteredVals[pubkey])
}

func Test_RegisterValidator_WithCache(t *testing.T) {
	ctx := context.Background()
	headFetcher := &blockchainTesting.ChainService{}
	builder := buildertesting.NewClient()
	s, err := NewService(ctx, WithRegistrationCache(), WithHeadFetcher(headFetcher), WithBuilderClient(&builder))
	require.NoError(t, err)
	pubkey := bytesutil.ToBytes2592([]byte("pubkey"))
	var feeRecipient [field_params.FeeRecipientLength]byte
	reg := &qrysmpb.ValidatorRegistrationV1{Pubkey: pubkey[:], Timestamp: uint64(time.Now().UTC().Unix()), FeeRecipient: feeRecipient[:]}
	require.NoError(t, s.RegisterValidator(ctx, []*qrysmpb.SignedValidatorRegistrationV1{{Message: reg}}))
	registration, err := s.registrationCache.RegistrationByIndex(0)
	require.NoError(t, err)
	require.DeepEqual(t, reg, registration)
}

func Test_BuilderMethodsWithouClient(t *testing.T) {
	s, err := NewService(context.Background())
	require.NoError(t, err)
	assert.Equal(t, false, s.Configured())

	_, err = s.GetHeader(context.Background(), 0, [field_params.ExecutionBlockHashLength]byte{}, [field_params.MLDSA87PubkeyLength]byte{})
	assert.ErrorContains(t, ErrNoBuilder.Error(), err)

	_, err = s.SubmitBlindedBlock(context.Background(), nil)
	assert.ErrorContains(t, ErrNoBuilder.Error(), err)

	err = s.RegisterValidator(context.Background(), nil)
	assert.ErrorContains(t, ErrNoBuilder.Error(), err)
}
