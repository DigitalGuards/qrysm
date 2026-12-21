package pqsec

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/qrysm/crypto/libp2pkey"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

const testTimeout = 20 * time.Second

// testPeer is one side of a test connection.
type testPeer struct {
	key       *nodekey.PrivateKey
	id        peer.ID
	transport *Transport
}

func newTestPeer(t testing.TB) *testPeer {
	t.Helper()
	key, err := nodekey.GenerateKey()
	require.NoError(t, err)
	libp2pKey, err := libp2pkey.FromNodeKey(key)
	require.NoError(t, err)
	transport, err := New(ID, libp2pKey)
	require.NoError(t, err)
	id, err := peer.IDFromPrivateKey(libp2pKey)
	require.NoError(t, err)
	return &testPeer{key: key, id: id, transport: transport}
}

// connPair returns the two ends of a TCP connection on the loopback interface.
func connPair(t testing.TB) (dialed, accepted net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, l.Close()) }()

	done := make(chan error, 1)
	go func() {
		var err error
		accepted, err = l.Accept()
		done <- err
	}()
	dialed, err = net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	require.NoError(t, <-done)
	t.Cleanup(func() {
		_ = dialed.Close()
		_ = accepted.Close()
	})
	return dialed, accepted
}

// secure runs the handshake on the two ends of a connection. The initiator expects the
// peer `dialed`, the recipient the peer `from`, which may be empty.
func secure(t testing.TB, initiator, recipient *testPeer, ic, rc net.Conn, dialed, from peer.ID) (is, rs sec.SecureConn, ierr, rerr error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		rs, rerr = recipient.transport.SecureInbound(ctx, rc, from)
	}()
	is, ierr = initiator.transport.SecureOutbound(ctx, ic, dialed)
	if ierr != nil {
		// A recipient which waits for the initiator's identity sees the
		// connection end.
		_ = ic.Close()
	}
	<-done
	return is, rs, ierr, rerr
}

// securePair returns the two ends of a secured connection between two new peers.
func securePair(t testing.TB) (initiator, recipient *testPeer, is, rs *session) {
	t.Helper()
	initiator, recipient = newTestPeer(t), newTestPeer(t)
	ic, rc := connPair(t)
	isc, rsc, ierr, rerr := secure(t, initiator, recipient, ic, rc, recipient.id, "")
	require.NoError(t, ierr)
	require.NoError(t, rerr)
	return initiator, recipient, isc.(*session), rsc.(*session)
}

// transfer writes data on one end of a connection and checks that it arrives on the
// other, reading with a buffer of the given size.
func transfer(t *testing.T, from, to net.Conn, data []byte, readSize int) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		n, err := from.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		done <- err
	}()
	got := make([]byte, 0, len(data))
	buf := make([]byte, readSize)
	for len(got) < len(data) {
		n, err := to.Read(buf)
		require.NoError(t, err)
		got = append(got, buf[:n]...)
	}
	require.NoError(t, <-done)
	if !bytes.Equal(got, data) {
		t.Fatalf("received data differs from the %d bytes sent", len(data))
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

func TestHandshake(t *testing.T) {
	initiator, recipient := newTestPeer(t), newTestPeer(t)
	ic, rc := connPair(t)
	is, rs, ierr, rerr := secure(t, initiator, recipient, ic, rc, recipient.id, "")
	require.NoError(t, ierr)
	require.NoError(t, rerr)

	// Each side knows who the other is.
	assert.Equal(t, initiator.id, is.LocalPeer())
	assert.Equal(t, recipient.id, is.RemotePeer())
	assert.Equal(t, recipient.id, rs.LocalPeer())
	assert.Equal(t, initiator.id, rs.RemotePeer())
	remote, err := libp2pkey.ToNodePublicKey(is.RemotePublicKey())
	require.NoError(t, err)
	assert.Equal(t, true, remote.Equal(recipient.key.Public()), "initiator has the wrong key of the recipient")
	remote, err = libp2pkey.ToNodePublicKey(rs.RemotePublicKey())
	require.NoError(t, err)
	assert.Equal(t, true, remote.Equal(initiator.key.Public()), "recipient has the wrong key of the initiator")
	assert.Equal(t, true, rs.RemotePeer().MatchesPublicKey(rs.RemotePublicKey()))
	assert.Equal(t, ic.LocalAddr().String(), is.LocalAddr().String())
	assert.Equal(t, ic.RemoteAddr().String(), is.RemoteAddr().String())
	// The handshake does not choose a stream multiplexer.
	assert.Equal(t, "", string(is.ConnState().StreamMultiplexer))

	// The two directions have different keys, and each side sends with the key the
	// other receives with.
	i, r := is.(*session), rs.(*session)
	assert.DeepEqual(t, i.enc.key, r.dec.key)
	assert.DeepEqual(t, r.enc.key, i.dec.key)
	assert.DeepNotEqual(t, i.enc.key, i.dec.key)

	// Data goes both ways, in frames of every size and read in pieces of every size.
	for _, size := range []int{1, 100, 4096, maxPlaintextSize - 1, maxPlaintextSize, maxPlaintextSize + 1, 300_000} {
		transfer(t, is, rs, randomBytes(t, size), 64*1024)
		transfer(t, rs, is, randomBytes(t, size), 1000)
	}
	transfer(t, is, rs, randomBytes(t, 5000), 1)

	// A write without data sends nothing.
	n, err := is.Write(nil)
	require.NoError(t, err)
	assert.Equal(t, 0, n)

	// Closing one end ends the other.
	require.NoError(t, is.Close())
	_, err = rs.Read(make([]byte, 1))
	assert.Equal(t, io.EOF, err)
}

// The recipient accepts a peer it expects and no other.
func TestHandshake_RecipientExpectsPeer(t *testing.T) {
	initiator, recipient, other := newTestPeer(t), newTestPeer(t), newTestPeer(t)

	ic, rc := connPair(t)
	_, _, ierr, rerr := secure(t, initiator, recipient, ic, rc, recipient.id, initiator.id)
	require.NoError(t, ierr)
	require.NoError(t, rerr)

	ic, rc = connPair(t)
	is, rs, _, rerr := secure(t, initiator, recipient, ic, rc, recipient.id, other.id)
	var mismatch sec.ErrPeerIDMismatch
	require.Equal(t, true, errors.As(rerr, &mismatch), "recipient error is %v", rerr)
	assert.Equal(t, other.id, mismatch.Expected)
	assert.Equal(t, initiator.id, mismatch.Actual)
	assert.Equal(t, true, rs == nil)
	// The initiator has finished its part and finds the connection closed.
	if is != nil {
		_, err := is.Read(make([]byte, 1))
		assert.NotNil(t, err)
	}
}

// A dial that reaches another peer than the one dialed fails, and the initiator does
// not tell that peer who it is.
func TestHandshake_InitiatorReachesWrongPeer(t *testing.T) {
	initiator, recipient, other := newTestPeer(t), newTestPeer(t), newTestPeer(t)
	ic, rc := connPair(t)

	// Everything the initiator sends is counted: it must stop after the hello.
	counter := &countConn{Conn: ic}
	is, rs, ierr, rerr := secure(t, initiator, recipient, counter, rc, other.id, "")
	var mismatch sec.ErrPeerIDMismatch
	require.Equal(t, true, errors.As(ierr, &mismatch), "initiator error is %v", ierr)
	assert.Equal(t, other.id, mismatch.Expected)
	assert.Equal(t, recipient.id, mismatch.Actual)
	assert.Equal(t, true, is == nil)
	assert.NotNil(t, rerr)
	assert.Equal(t, true, rs == nil)
	assert.Equal(t, lengthPrefixLen+helloSize, counter.written)
}

// countConn counts what is written to a connection.
type countConn struct {
	net.Conn
	written int
	writes  int
}

func (c *countConn) Write(p []byte) (int, error) {
	c.written += len(p)
	c.writes++
	return c.Conn.Write(p)
}

// tamperConn changes one byte of what is written to a connection.
type tamperConn struct {
	net.Conn
	offset  int // position of the byte in everything written
	written int
}

func (c *tamperConn) Write(p []byte) (int, error) {
	start := c.written
	c.written += len(p)
	if c.offset < start || c.offset >= c.written {
		return c.Conn.Write(p)
	}
	q := append([]byte(nil), p...)
	q[c.offset-start] ^= 1
	if _, err := c.Conn.Write(q); err != nil {
		return 0, err
	}
	return len(p), nil
}

// A handshake of which a party in the middle has changed a message fails.
func TestHandshake_Tampering(t *testing.T) {
	// The hello and the ack are followed by the identity message of their sender.
	const identityOffset = lengthPrefixLen + helloSize
	require.Equal(t, helloSize, ackSize)

	tests := []struct {
		name        string
		byInitiator bool
		offset      int
	}{
		{name: "length of hello", byInitiator: true, offset: 1},
		{name: "nonce of hello", byInitiator: true, offset: lengthPrefixLen + 5},
		{name: "ML-KEM key of hello", byInitiator: true, offset: lengthPrefixLen + nonceLen + 700},
		{name: "length of ack", offset: 1},
		{name: "nonce of ack", offset: lengthPrefixLen + 5},
		{name: "ciphertext of ack", offset: lengthPrefixLen + nonceLen + 700},
		// The upper byte of the length: the message is then too short or too long,
		// whatever the length of the signature in it.
		{name: "length of identity of recipient", offset: identityOffset},
		{name: "key in identity of recipient", offset: identityOffset + lengthPrefixLen + 100},
		{name: "signature in identity of recipient", offset: identityOffset + lengthPrefixLen + nodekey.PublicKeySize + 100},
		{name: "key in identity of initiator", byInitiator: true, offset: identityOffset + lengthPrefixLen + 100},
		{name: "signature in identity of initiator", byInitiator: true, offset: identityOffset + lengthPrefixLen + nodekey.PublicKeySize + 100},
	}
	initiator, recipient := newTestPeer(t), newTestPeer(t)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ic, rc := connPair(t)
			if test.byInitiator {
				ic = &tamperConn{Conn: ic, offset: test.offset}
			} else {
				rc = &tamperConn{Conn: rc, offset: test.offset}
			}
			is, rs, ierr, rerr := secure(t, initiator, recipient, ic, rc, recipient.id, "")
			assert.NotNil(t, rerr, "recipient accepted the handshake")
			assert.Equal(t, true, rs == nil)
			if ierr != nil {
				assert.Equal(t, true, is == nil)
				return
			}
			// The last message of the handshake is the initiator's. If that one
			// was changed, the initiator has finished and finds the connection
			// closed by the recipient.
			_, err := is.Read(make([]byte, 1))
			assert.NotNil(t, err, "initiator can read after a failed handshake")
		})
	}
}

// A handshake message of the wrong size is refused before anything is computed.
func TestHandshake_MessageSizes(t *testing.T) {
	recipient := newTestPeer(t)
	for _, size := range []int{0, helloSize - 1, helloSize + 1, maxIdentitySize + 1} {
		ic, rc := connPair(t)
		go func() {
			packet := make([]byte, lengthPrefixLen+size)
			packet[0], packet[1] = byte(size>>8), byte(size)
			_, _ = ic.Write(packet)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		_, err := recipient.transport.SecureInbound(ctx, rc, "")
		cancel()
		assert.Equal(t, errHandshakeMsgSize, err, "hello of %d bytes", size)
	}
	_, err := newPacket(make([]byte, maxIdentitySize+1))
	assert.Equal(t, errHandshakeMsgSize, err)

	// The sizes which the handshake can take, for the record.
	t.Logf("hello %d bytes, ack %d bytes, identity %d to %d bytes", lengthPrefixLen+helloSize, lengthPrefixLen+ackSize,
		lengthPrefixLen+minIdentitySize, lengthPrefixLen+maxIdentitySize)
}

// A handshake ends when its context ends, and the connection is closed.
func TestHandshake_Context(t *testing.T) {
	recipient := newTestPeer(t)

	// Nothing arrives, and the context is cancelled.
	_, rc := connPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := recipient.transport.SecureInbound(ctx, rc, "")
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		assert.Equal(t, context.Canceled, err)
	case <-time.After(testTimeout):
		t.Fatal("handshake did not end with its context")
	}
	_, err := rc.Write([]byte{0})
	assert.NotNil(t, err, "connection is open after the handshake was cancelled")

	// Nothing arrives, and the deadline of the context passes.
	_, rc = connPair(t)
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = recipient.transport.SecureInbound(ctx, rc, "")
	assert.NotNil(t, err)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("handshake took %v to end with its deadline", elapsed)
	}
}

// Many handshakes with the same keys at the same time.
func TestHandshake_Concurrent(t *testing.T) {
	initiator, recipient := newTestPeer(t), newTestPeer(t)
	var wg sync.WaitGroup
	for range 8 {
		ic, rc := connPair(t)
		wg.Go(func() {
			is, rs, ierr, rerr := secure(t, initiator, recipient, ic, rc, recipient.id, initiator.id)
			if ierr != nil || rerr != nil {
				t.Errorf("handshake failed: %v, %v", ierr, rerr)
				return
			}
			data := bytes.Repeat([]byte{7}, 10_000)
			go func() { _, _ = is.Write(data) }()
			got := make([]byte, len(data))
			if _, err := io.ReadFull(rs, got); err != nil || !bytes.Equal(got, data) {
				t.Errorf("transfer failed: %v", err)
			}
		})
	}
	wg.Wait()
}

func TestNew_OtherKeyType(t *testing.T) {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	_, err = New(ID, key)
	assert.ErrorContains(t, "not a Falcon-1024 node key", err)
}

// Write splits data into frames, and no frame is larger than the length in front of it
// can say.
func TestFrames_Split(t *testing.T) {
	_, _, is, rs := securePair(t)
	counter := &countConn{Conn: is.conn}
	is.conn = counter

	data := randomBytes(t, 3*maxPlaintextSize+10)
	transfer(t, is, rs, data, 64*1024)
	assert.Equal(t, 4, counter.writes)
	assert.Equal(t, len(data)+4*(lengthPrefixLen+tagLen), counter.written)
}

// A frame which is changed, sent twice or sent out of order does not open, and nothing
// is read from the connection after it.
func TestFrames_Tampering(t *testing.T) {
	read := func(c net.Conn) ([]byte, error) {
		_ = c.SetReadDeadline(time.Now().Add(testTimeout))
		buf := make([]byte, 100)
		n, err := c.Read(buf)
		return buf[:n], err
	}

	t.Run("modified", func(t *testing.T) {
		for _, offset := range []int{0, 1, lengthPrefixLen, lengthPrefixLen + 3, lengthPrefixLen + 5 + tagLen - 1} {
			_, _, is, rs := securePair(t)
			is.conn = &tamperConn{Conn: is.conn, offset: offset}
			_, err := is.Write([]byte("hello"))
			require.NoError(t, err)
			// A changed length makes the reader wait for more than was sent.
			require.NoError(t, is.Close())
			_, err = read(rs)
			assert.NotNil(t, err, "frame with byte %d changed was accepted", offset)
			_, err2 := read(rs)
			assert.Equal(t, err, err2)
		}
	})
	t.Run("repeated", func(t *testing.T) {
		_, _, is, rs := securePair(t)
		raw := is.conn
		record := &recordConn{Conn: raw}
		is.conn = record
		_, err := is.Write([]byte("hello"))
		require.NoError(t, err)
		_, err = raw.Write(record.frames[0])
		require.NoError(t, err)

		got, err := read(rs)
		require.NoError(t, err)
		assert.DeepEqual(t, []byte("hello"), got)
		_, err = read(rs)
		assert.Equal(t, errBadFrame, err)
		// Later frames are not read either, though they are valid.
		_, err = is.Write([]byte("more"))
		require.NoError(t, err)
		_, err = read(rs)
		assert.Equal(t, errBadFrame, err)
	})
	t.Run("out of order", func(t *testing.T) {
		_, _, is, rs := securePair(t)
		raw := is.conn
		record := &recordConn{Conn: raw, hold: true}
		is.conn = record
		_, err := is.Write([]byte("first"))
		require.NoError(t, err)
		_, err = is.Write([]byte("second"))
		require.NoError(t, err)
		_, err = raw.Write(append(record.frames[1], record.frames[0]...))
		require.NoError(t, err)
		_, err = read(rs)
		assert.Equal(t, errBadFrame, err)
	})
	t.Run("dropped", func(t *testing.T) {
		_, _, is, rs := securePair(t)
		raw := is.conn
		record := &recordConn{Conn: raw, hold: true}
		is.conn = record
		_, err := is.Write([]byte("first"))
		require.NoError(t, err)
		_, err = is.Write([]byte("second"))
		require.NoError(t, err)
		_, err = raw.Write(record.frames[1])
		require.NoError(t, err)
		_, err = read(rs)
		assert.Equal(t, errBadFrame, err)
	})
	t.Run("without data", func(t *testing.T) {
		_, _, is, rs := securePair(t)
		// A frame which holds nothing but a valid tag.
		frame, err := is.enc.seal(make([]byte, lengthPrefixLen), nil)
		require.NoError(t, err)
		frame[1] = tagLen
		_, err = is.conn.Write(frame)
		require.NoError(t, err)
		_, err = read(rs)
		assert.Equal(t, errEmptyFrame, err)
	})
	t.Run("cut off", func(t *testing.T) {
		_, _, is, rs := securePair(t)
		raw := is.conn
		record := &recordConn{Conn: raw, hold: true}
		is.conn = record
		_, err := is.Write([]byte("hello"))
		require.NoError(t, err)
		_, err = raw.Write(record.frames[0][:10])
		require.NoError(t, err)
		require.NoError(t, raw.Close())
		_, err = read(rs)
		assert.Equal(t, io.ErrUnexpectedEOF, err)
	})
}

// recordConn keeps the frames which are written to a connection. If hold is set, it
// does not send them.
type recordConn struct {
	net.Conn
	hold   bool
	frames [][]byte
}

func (c *recordConn) Write(p []byte) (int, error) {
	c.frames = append(c.frames, append([]byte(nil), p...))
	if c.hold {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// The key of a direction is replaced after a number of frames, on both sides at the
// same frame.
func TestFrames_Rekey(t *testing.T) {
	_, _, is, rs := securePair(t)
	const interval = 3
	for _, c := range []*frameCipher{is.enc, is.dec, rs.enc, rs.dec} {
		assert.Equal(t, uint64(rekeyInterval), c.rekeyAfter)
		c.rekeyAfter = interval
	}
	firstKey := append([]byte(nil), is.enc.key...)
	otherKey := append([]byte(nil), rs.enc.key...)

	keys := map[string]bool{string(firstKey): true}
	for i := range 4 * interval {
		transfer(t, is, rs, randomBytes(t, 100), 1000)
		assert.DeepEqual(t, is.enc.key, rs.dec.key)
		assert.Equal(t, uint64((i+1)%interval), is.enc.count)
		assert.Equal(t, is.enc.count, rs.dec.count)
		keys[string(is.enc.key)] = true
	}
	// The key was replaced four times, by a new key each time.
	assert.Equal(t, 5, len(keys))
	// The other direction has sent nothing and has its first key.
	assert.DeepEqual(t, otherKey, rs.enc.key)
	assert.Equal(t, uint64(0), rs.enc.count)
	transfer(t, rs, is, randomBytes(t, 100), 1000)

	// A side which does not replace its key can't read on.
	rs.dec.rekeyAfter = rekeyInterval
	for range interval {
		transfer(t, is, rs, []byte("data"), 100)
	}
	go func() { _, _ = is.Write([]byte("data")) }()
	_ = rs.SetReadDeadline(time.Now().Add(testTimeout))
	_, err := rs.Read(make([]byte, 100))
	assert.Equal(t, errBadFrame, err)
}

// A read deadline that passes while no frame is on its way does not end the connection.
func TestRead_DeadlineWhileIdle(t *testing.T) {
	_, _, is, rs := securePair(t)

	require.NoError(t, rs.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	_, err := rs.Read(make([]byte, 10))
	var netErr net.Error
	require.Equal(t, true, errors.As(err, &netErr) && netErr.Timeout(), "read error is %v", err)

	require.NoError(t, rs.SetReadDeadline(time.Time{}))
	transfer(t, is, rs, []byte("still here"), 100)
}

// An error of a write ends writing: the frame counters of the two sides are out of step
// after it.
func TestWrite_ErrorIsFinal(t *testing.T) {
	_, _, is, _ := securePair(t)
	require.NoError(t, is.SetWriteDeadline(time.Now().Add(-time.Second)))
	_, err := is.Write([]byte("data"))
	require.NotNil(t, err)
	require.NoError(t, is.SetWriteDeadline(time.Time{}))
	_, err2 := is.Write([]byte("data"))
	assert.Equal(t, err, err2)
}

// BenchmarkHandshake measures a whole handshake, the work of both sides.
func BenchmarkHandshake(b *testing.B) {
	initiator, recipient := newTestPeer(b), newTestPeer(b)
	ctx := context.Background()

	for b.Loop() {
		ic, rc := net.Pipe()
		done := make(chan error, 1)
		go func() {
			_, err := recipient.transport.SecureInbound(ctx, rc, "")
			done <- err
		}()
		_, err := initiator.transport.SecureOutbound(ctx, ic, recipient.id)
		require.NoError(b, err)
		require.NoError(b, <-done)
		_ = ic.Close()
		_ = rc.Close()
	}
}

// BenchmarkFrames measures the transfer of data in frames of the largest size: sealing,
// a TCP connection on the loopback interface, and opening.
func BenchmarkFrames(b *testing.B) {
	_, _, is, rs := securePair(b)
	go func() {
		_, _ = io.Copy(io.Discard, rs)
	}()
	data := make([]byte, maxPlaintextSize)
	b.SetBytes(int64(len(data)))

	for b.Loop() {
		_, err := is.Write(data)
		require.NoError(b, err)
	}
}
