package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type fakeClientConn struct {
	host           string
	invokeErr      error
	invokeCalls    int
	invokeFn       func(method string, reply interface{}) error
	newStreamErr   error
	newStreamCalls int
	closed         bool
}

func (f *fakeClientConn) Invoke(_ context.Context, method string, _ interface{}, reply interface{}, _ ...grpc.CallOption) error {
	f.invokeCalls++
	if f.invokeFn != nil {
		return f.invokeFn(method, reply)
	}
	return f.invokeErr
}

func (f *fakeClientConn) NewStream(_ context.Context, _ *grpc.StreamDesc, _ string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	f.newStreamCalls++
	if f.newStreamErr != nil {
		return nil, f.newStreamErr
	}
	return &fakeClientStream{}, nil
}

func (f *fakeClientConn) Close() error {
	f.closed = true
	return nil
}

type fakeClientStream struct{}

func (*fakeClientStream) Header() (metadata.MD, error) { return nil, nil }
func (*fakeClientStream) Trailer() metadata.MD         { return nil }
func (*fakeClientStream) CloseSend() error             { return nil }
func (*fakeClientStream) Context() context.Context     { return context.Background() }
func (*fakeClientStream) SendMsg(interface{}) error    { return nil }
func (*fakeClientStream) RecvMsg(interface{}) error    { return nil }

type fakeNodeClient struct {
	getSyncStatusCalls int
	syncStatus         *qrysmpb.SyncStatus
	err                error
}

func (f *fakeNodeClient) GetSyncStatus(_ context.Context, _ *emptypb.Empty) (*qrysmpb.SyncStatus, error) {
	f.getSyncStatusCalls++
	return f.syncStatus, f.err
}

func (*fakeNodeClient) GetGenesis(context.Context, *emptypb.Empty) (*qrysmpb.Genesis, error) {
	return nil, nil
}

func (*fakeNodeClient) GetVersion(context.Context, *emptypb.Empty) (*qrysmpb.Version, error) {
	return nil, nil
}

func (*fakeNodeClient) ListPeers(context.Context, *emptypb.Empty) (*qrysmpb.Peers, error) {
	return nil, nil
}

func TestGrpcConnectionProvider_InvokeFailsOverToHealthyHost(t *testing.T) {
	primary := &fakeClientConn{
		host:      "primary:4000",
		invokeErr: status.Error(codes.Unavailable, "primary unavailable"),
	}
	secondary := &fakeClientConn{host: "secondary:4000"}

	provider := &grpcConnectionProvider{
		ctx:         context.Background(),
		endpoints:   []string{"primary:4000", "secondary:4000"},
		currentHost: "primary:4000",
		currentIdx:  0,
		conn:        primary,
		dial: func(_ context.Context, host string) (closableClientConn, error) {
			if host == secondary.host {
				return secondary, nil
			}
			return primary, nil
		},
		checkSyncStatus: func(_ context.Context, conn grpc.ClientConnInterface) (bool, error) {
			switch conn.(*fakeClientConn).host {
			case primary.host:
				return false, status.Error(codes.Unavailable, "primary unavailable")
			case secondary.host:
				return false, nil
			default:
				return false, nil
			}
		},
		healthCheckTimeout: time.Second,
	}

	err := provider.Invoke(context.Background(), "/qrysm.Node/GetSyncStatus", &emptypb.Empty{}, &emptypb.Empty{})
	require.NoError(t, err)
	assert.Equal(t, "secondary:4000", provider.CurrentHost())
	assert.Equal(t, 1, secondary.invokeCalls)
	assert.Equal(t, true, primary.closed)
}

func TestWaitForSync_SwitchesToHealthyHost(t *testing.T) {
	primary := &fakeClientConn{host: "primary:4000"}
	secondary := &fakeClientConn{host: "secondary:4000"}

	provider := &grpcConnectionProvider{
		ctx:         context.Background(),
		endpoints:   []string{"primary:4000", "secondary:4000"},
		currentHost: "primary:4000",
		currentIdx:  0,
		conn:        primary,
		dial: func(_ context.Context, host string) (closableClientConn, error) {
			if host == secondary.host {
				return secondary, nil
			}
			return primary, nil
		},
		checkSyncStatus: func(_ context.Context, conn grpc.ClientConnInterface) (bool, error) {
			return conn.(*fakeClientConn).host == primary.host, nil
		},
		healthCheckTimeout: time.Second,
	}

	node := &fakeNodeClient{
		syncStatus: &qrysmpb.SyncStatus{Syncing: true},
	}
	v := &validator{
		grpcHealthTracker: provider,
		node:              node,
	}

	require.NoError(t, v.WaitForSync(context.Background()))
	assert.Equal(t, "secondary:4000", provider.CurrentHost())
	assert.Equal(t, 0, node.getSyncStatusCalls)
}

// fakeNodes returns a provider for one node per health, connected to the first one. The function lists the
// hosts of all open connections.
func fakeNodes(t *testing.T, nodes ...nodeHealth) (*grpcConnectionProvider, func() []string) {
	var mu sync.Mutex
	var conns []*fakeClientConn
	provider := &grpcConnectionProvider{ctx: context.Background()}
	health := make(map[string]nodeHealth, len(nodes))
	provider.dial = func(_ context.Context, host string) (closableClientConn, error) {
		mu.Lock()
		defer mu.Unlock()
		conns = append(conns, &fakeClientConn{host: host})
		return conns[len(conns)-1], nil
	}
	provider.checkSyncStatus = func(_ context.Context, conn grpc.ClientConnInterface) (bool, error) {
		return health[conn.(*fakeClientConn).host] == nodeUnhealthy, nil
	}
	provider.checkReady = func(_ context.Context, conn grpc.ClientConnInterface) error {
		if health[conn.(*fakeClientConn).host] != nodeReady {
			return errors.New("optimistic")
		}
		return nil
	}
	for i, h := range nodes {
		host := string(rune('a' + i))
		health[host] = h
		provider.endpoints = append(provider.endpoints, host)
	}
	provider.currentHost = provider.endpoints[0]
	var err error
	provider.conn, err = provider.dial(context.Background(), provider.currentHost)
	require.NoError(t, err)
	return provider, func() []string {
		mu.Lock()
		defer mu.Unlock()
		var open []string
		for _, c := range conns {
			if !c.closed {
				open = append(open, c.host)
			}
		}
		return open
	}
}

func TestGrpcConnectionProvider_EnsureHealthy(t *testing.T) {
	for _, tt := range []struct {
		name    string
		nodes   []nodeHealth
		host    string
		wantErr string
	}{
		{name: "ready", nodes: []nodeHealth{nodeReady, nodeReady}, host: "a"},
		{name: "not ready, the other one is", nodes: []nodeHealth{nodeNotReady, nodeReady}, host: "b"},
		{name: "not ready, only the third one is", nodes: []nodeHealth{nodeNotReady, nodeNotReady, nodeReady}, host: "c"},
		{name: "no node is ready", nodes: []nodeHealth{nodeNotReady, nodeNotReady}, host: "a"},
		{name: "not ready, the other one is unhealthy", nodes: []nodeHealth{nodeNotReady, nodeUnhealthy}, host: "a"},
		{name: "not ready, no other node", nodes: []nodeHealth{nodeNotReady}, host: "a"},
		{name: "unhealthy, the other one is not ready", nodes: []nodeHealth{nodeUnhealthy, nodeNotReady}, host: "b"},
		{name: "unhealthy, the second one is not ready, the third one is", nodes: []nodeHealth{nodeUnhealthy, nodeNotReady, nodeReady}, host: "c"},
		{name: "all unhealthy", nodes: []nodeHealth{nodeUnhealthy, nodeUnhealthy}, host: "a", wantErr: "could not find healthy beacon RPC endpoint"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provider, open := fakeNodes(t, tt.nodes...)
			err := provider.EnsureHealthy(context.Background())
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, tt.wantErr, err)
			}
			assert.Equal(t, tt.host, provider.CurrentHost())
			assert.DeepEqual(t, []string{tt.host}, open())
		})
	}
}

// All duties of a slot can fail at the same moment. Without a shared check each of them connects to the next node
// and closes the connection of the one before it. The check also has to go on when the duty that started it ends.
func TestGrpcConnectionProvider_EnsureHealthy_SharedCheck(t *testing.T) {
	provider, open := fakeNodes(t, nodeUnhealthy, nodeReady)
	release := make(chan struct{})
	check, dial := provider.checkSyncStatus, provider.dial
	provider.checkSyncStatus = func(ctx context.Context, conn grpc.ClientConnInterface) (bool, error) {
		select {
		case <-release:
			return check(ctx, conn)
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	var dials atomic.Int32
	provider.dial = func(ctx context.Context, host string) (closableClientConn, error) {
		dials.Add(1)
		return dial(ctx, host)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 20 {
		require.ErrorIs(t, provider.EnsureHealthy(ctx), context.Canceled)
	}
	// The two pauses let every check start, and every check that is not shared connect.
	time.Sleep(20 * time.Millisecond)
	close(release)
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, provider.EnsureHealthy(context.Background()))
	assert.Equal(t, int32(1), dials.Load())
	assert.Equal(t, "b", provider.CurrentHost())
	assert.DeepEqual(t, []string{"b"}, open())
}

// testBeaconNode is a beacon node that can hang, be in optimistic mode or be without its execution client.
type testBeaconNode struct {
	qrysmpb.UnimplementedNodeServer
	qrysmpb.UnimplementedBeaconNodeValidatorServer
	hangs       bool
	optimistic  bool
	noExecution bool
}

func (n *testBeaconNode) answer(ctx context.Context) error {
	if n.hangs {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (n *testBeaconNode) GetSyncStatus(ctx context.Context, _ *emptypb.Empty) (*qrysmpb.SyncStatus, error) {
	return &qrysmpb.SyncStatus{}, n.answer(ctx)
}

func (n *testBeaconNode) GetSyncMessageBlockRoot(ctx context.Context, _ *emptypb.Empty) (*qrysmpb.SyncMessageBlockRootResponse, error) {
	if n.optimistic {
		return nil, status.Error(codes.Unavailable, "the node is currently optimistic and cannot serve validators")
	}
	return &qrysmpb.SyncMessageBlockRootResponse{}, n.answer(ctx)
}

func (n *testBeaconNode) GetExecutionConnectionStatus(ctx context.Context, _ *emptypb.Empty) (*qrysmpb.ExecutionConnectionStatus, error) {
	connectionStatus := &qrysmpb.ExecutionConnectionStatus{}
	if n.noExecution {
		connectionStatus.CurrentConnectionError = "HeaderByNumber: connection refused"
	}
	return connectionStatus, n.answer(ctx)
}

func (n *testBeaconNode) start(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	qrysmpb.RegisterNodeServer(server, n)
	qrysmpb.RegisterBeaconNodeValidatorServer(server, n)
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

func TestGrpcConnectionProvider_LeavesNodeThatCannotServe(t *testing.T) {
	for _, tt := range []struct {
		name string
		node *testBeaconNode
	}{
		{name: "hangs", node: &testBeaconNode{hangs: true}},
		{name: "optimistic", node: &testBeaconNode{optimistic: true}},
		{name: "no execution client", node: &testBeaconNode{noExecution: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			healthy := (&testBeaconNode{}).start(t)
			provider, err := newGrpcConnectionProvider(ctx, tt.node.start(t)+","+healthy, []grpc.DialOption{
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			})
			require.NoError(t, err)
			defer func() {
				require.NoError(t, provider.Close())
			}()
			provider.healthCheckTimeout = 200 * time.Millisecond

			// A duty that waits for a hanging node ends when the client goes over to the other node.
			duty := make(chan struct{})
			go func() {
				defer close(duty)
				_, _ = qrysmpb.NewBeaconNodeValidatorClient(provider).GetSyncMessageBlockRoot(ctx, &emptypb.Empty{})
			}()
			require.NoError(t, provider.EnsureHealthy(ctx))
			<-duty
			require.NoError(t, ctx.Err())
			assert.Equal(t, healthy, provider.CurrentHost())
			_, err = qrysmpb.NewBeaconNodeValidatorClient(provider).GetSyncMessageBlockRoot(ctx, &emptypb.Empty{})
			require.NoError(t, err)
		})
	}
}
