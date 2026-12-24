package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	grpcretry "github.com/grpc-ecosystem/go-grpc-middleware/retry"
	"github.com/sirupsen/logrus"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const grpcHealthCheckTimeout = 5 * time.Second

// nodeHealth tells how useful a beacon node is for the validator client. Higher is better.
type nodeHealth int

const (
	// nodeUnhealthy does not answer, or is syncing.
	nodeUnhealthy nodeHealth = iota
	// nodeNotReady answers and is not syncing, but cannot serve validators at the moment.
	nodeNotReady
	nodeReady
)

type closableClientConn interface {
	grpc.ClientConnInterface
	Close() error
}

type grpcHealthTracker interface {
	EnsureHealthy(context.Context) error
	CurrentHost() string
}

type grpcConnectionProvider struct {
	ctx         context.Context
	healthCheck singleflight.Group
	mu          sync.RWMutex
	endpoints   []string
	currentHost string
	currentIdx  int
	conn        closableClientConn

	dial               func(context.Context, string) (closableClientConn, error)
	checkSyncStatus    func(context.Context, grpc.ClientConnInterface) (bool, error)
	checkReady         func(context.Context, grpc.ClientConnInterface) error
	healthCheckTimeout time.Duration
}

func newGrpcConnectionProvider(
	ctx context.Context,
	endpoint string,
	dialOpts []grpc.DialOption,
) (*grpcConnectionProvider, error) {
	endpoints := splitGRPCEndpoints(endpoint)
	provider := &grpcConnectionProvider{
		ctx:       ctx,
		endpoints: endpoints,
		dial: func(ctx context.Context, host string) (closableClientConn, error) {
			return grpc.DialContext(ctx, host, dialOpts...)
		},
		checkSyncStatus: func(ctx context.Context, conn grpc.ClientConnInterface) (bool, error) {
			resp, err := qrysmpb.NewNodeClient(conn).GetSyncStatus(ctx, &emptypb.Empty{}, grpcretry.Disable())
			if err != nil {
				return false, err
			}
			return resp.Syncing, nil
		},
		checkReady: func(ctx context.Context, conn grpc.ClientConnInterface) error {
			// A node in optimistic mode refuses this request, as it refuses all duties.
			_, err := qrysmpb.NewBeaconNodeValidatorClient(conn).GetSyncMessageBlockRoot(ctx, &emptypb.Empty{}, grpcretry.Disable())
			if err != nil {
				return err
			}
			// Without its execution client a node stays at its old head, and validators vote for that one.
			execution, err := qrysmpb.NewNodeClient(conn).GetExecutionConnectionStatus(ctx, &emptypb.Empty{}, grpcretry.Disable())
			if err != nil {
				return err
			}
			if execution.CurrentConnectionError != "" {
				return errors.New("beacon node has no connection to its execution client")
			}
			return nil
		},
		healthCheckTimeout: grpcHealthCheckTimeout,
	}

	for i, host := range endpoints {
		conn, err := provider.dial(ctx, host)
		if err != nil {
			if i == len(endpoints)-1 {
				return nil, err
			}
			continue
		}
		provider.conn = conn
		provider.currentHost = host
		provider.currentIdx = i
		return provider, nil
	}

	return nil, fmt.Errorf("could not dial any beacon RPC endpoint from %q", endpoint)
}

func splitGRPCEndpoints(endpoint string) []string {
	parts := strings.Split(endpoint, ",")
	endpoints := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		endpoints = append(endpoints, trimmed)
	}
	if len(endpoints) == 0 {
		return []string{endpoint}
	}
	return endpoints
}

func (p *grpcConnectionProvider) CurrentHost() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.currentHost
}

func (p *grpcConnectionProvider) Invoke(ctx context.Context, method string, args interface{}, reply interface{}, opts ...grpc.CallOption) error {
	conn := p.currentConn()
	if conn == nil {
		return errors.New("no beacon RPC connection")
	}
	err := conn.Invoke(ctx, method, args, reply, opts...)
	if !shouldFailoverGRPCError(err) {
		return err
	}
	if failoverErr := p.EnsureHealthy(ctx); failoverErr != nil {
		return err
	}
	conn = p.currentConn()
	if conn == nil {
		return err
	}
	return conn.Invoke(ctx, method, args, reply, opts...)
}

func (p *grpcConnectionProvider) NewStream(
	ctx context.Context,
	desc *grpc.StreamDesc,
	method string,
	opts ...grpc.CallOption,
) (grpc.ClientStream, error) {
	conn := p.currentConn()
	if conn == nil {
		return nil, errors.New("no beacon RPC connection")
	}
	stream, err := conn.NewStream(ctx, desc, method, opts...)
	if !shouldFailoverGRPCError(err) {
		return stream, err
	}
	if failoverErr := p.EnsureHealthy(ctx); failoverErr != nil {
		return nil, err
	}
	conn = p.currentConn()
	if conn == nil {
		return nil, err
	}
	return conn.NewStream(ctx, desc, method, opts...)
}

func (p *grpcConnectionProvider) Close() error {
	p.mu.Lock()
	conn := p.conn
	p.conn = nil
	p.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

// EnsureHealthy keeps the current connection if its beacon node is ready to serve validators, and otherwise
// switches to a better one. Without a better one it stays with a node that is synced but not ready. Callers at
// the same time share one check, because every switch closes the connection before it.
func (p *grpcConnectionProvider) EnsureHealthy(ctx context.Context) error {
	// The check does not depend on the caller that starts it: a duty can end while the others still wait.
	result := p.healthCheck.DoChan("", func() (any, error) {
		return nil, p.ensureHealthy(p.ctx)
	})
	select {
	case r := <-result:
		return r.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *grpcConnectionProvider) ensureHealthy(ctx context.Context) error {
	currentConn, currentHost, currentIdx := p.snapshot()
	best, reason := nodeUnhealthy, error(nil)
	if currentConn != nil {
		best, reason = p.connHealth(ctx, currentConn)
	}

	var errs []string
	var betterConn closableClientConn
	var betterIdx int
	for attempt := 1; attempt < len(p.endpoints) && best < nodeReady; attempt++ {
		idx := (currentIdx + attempt) % len(p.endpoints)
		host := p.endpoints[idx]
		conn, err := p.dial(ctx, host)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", host, err))
			continue
		}
		health, err := p.connHealth(ctx, conn)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", host, err))
		}
		if health <= best {
			_ = conn.Close()
			continue
		}
		if betterConn != nil {
			_ = betterConn.Close()
		}
		best, betterConn, betterIdx = health, conn, idx
	}
	if betterConn != nil {
		p.swapConnection(betterIdx, p.endpoints[betterIdx], betterConn)
		log.WithFields(logrus.Fields{
			"previousHost": currentHost,
			"newHost":      p.endpoints[betterIdx],
			"reason":       reason,
		}).Info("Switched gRPC endpoint")
		return nil
	}
	if best > nodeUnhealthy {
		return nil
	}

	if currentHost == "" {
		return fmt.Errorf("could not find healthy beacon RPC endpoint: %s", strings.Join(errs, "; "))
	}

	conn, err := p.dial(ctx, currentHost)
	if err == nil {
		healthy, healthErr := p.isHealthyConn(ctx, conn)
		if healthErr == nil && healthy {
			p.swapConnection(currentIdx, currentHost, conn)
			log.WithField("host", currentHost).Info("Reconnected to healthy beacon node")
			return nil
		}
		if healthErr != nil {
			err = healthErr
		} else {
			err = errors.New("beacon node still syncing")
		}
		_ = conn.Close()
	}
	errs = append(errs, fmt.Sprintf("%s: %v", currentHost, err))
	return fmt.Errorf("could not find healthy beacon RPC endpoint: %s", strings.Join(errs, "; "))
}

func (p *grpcConnectionProvider) snapshot() (closableClientConn, string, int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.conn, p.currentHost, p.currentIdx
}

func (p *grpcConnectionProvider) currentConn() closableClientConn {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.conn
}

func (p *grpcConnectionProvider) swapConnection(idx int, host string, conn closableClientConn) {
	p.mu.Lock()
	oldConn := p.conn
	p.conn = conn
	p.currentIdx = idx
	p.currentHost = host
	p.mu.Unlock()
	if oldConn != nil && oldConn != conn {
		_ = oldConn.Close()
	}
}

// connHealth asks a beacon node how useful it is. The error tells why it is not ready.
func (p *grpcConnectionProvider) connHealth(ctx context.Context, conn grpc.ClientConnInterface) (nodeHealth, error) {
	healthy, err := p.isHealthyConn(ctx, conn)
	if err != nil {
		return nodeUnhealthy, err
	}
	if !healthy {
		return nodeUnhealthy, errors.New("beacon node still syncing")
	}
	if p.checkReady == nil || len(p.endpoints) == 1 {
		return nodeReady, nil
	}
	checkCtx, cancel := p.withCheckTimeout(ctx)
	defer cancel()
	if err := p.checkReady(checkCtx, conn); err != nil {
		return nodeNotReady, err
	}
	return nodeReady, nil
}

func (p *grpcConnectionProvider) isHealthyConn(ctx context.Context, conn grpc.ClientConnInterface) (bool, error) {
	checkCtx, cancel := p.withCheckTimeout(ctx)
	defer cancel()

	syncing, err := p.checkSyncStatus(checkCtx, conn)
	if err != nil {
		return false, err
	}
	return !syncing, nil
}

func (p *grpcConnectionProvider) withCheckTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := p.healthCheckTimeout
	if timeout <= 0 {
		timeout = grpcHealthCheckTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

func shouldFailoverGRPCError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	st, ok := status.FromError(err)
	return ok && st.Code() == codes.Unavailable
}
