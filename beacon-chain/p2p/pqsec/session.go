package pqsec

import (
	"bufio"
	"context"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/pkg/errors"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/qrysm/crypto/libp2pkey"
)

const (
	// maxFrameSize is the largest sealed frame: the two-byte length in front of a
	// frame can say no more.
	maxFrameSize = 0xffff

	// maxPlaintextSize is the most data one frame carries. Write splits what it is
	// given into frames of this size.
	maxPlaintextSize = maxFrameSize - tagLen

	// rekeyInterval is the number of frames a key seals. After that many frames the
	// key of the direction is replaced by a key derived from it. A key thus protects
	// 4 GiB at most, far below the amount of data for which AES-GCM under one key
	// stops being safe, however long a connection lives.
	rekeyInterval = 1 << 16
)

var (
	errBadFrame   = errors.New("can't open frame")
	errEmptyFrame = errors.New("frame without data")
)

// frameCipher is one direction of a session: the AES-256-GCM instance for the key of
// that direction, and the counter its nonces are taken from.
type frameCipher struct {
	aead  cipher.AEAD
	key   []byte
	count uint64
	nonce [nonceSize]byte

	// rekeyAfter is rekeyInterval, other than in tests.
	rekeyAfter uint64
}

func newFrameCipher(key []byte) (*frameCipher, error) {
	if len(key) != keyLen {
		return nil, errors.Errorf("invalid frame key length %d, need %d", len(key), keyLen)
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &frameCipher{aead: aead, key: key, rekeyAfter: rekeyInterval}, nil
}

// seal appends the sealed plaintext to dst.
func (c *frameCipher) seal(dst, plain []byte) ([]byte, error) {
	out := c.aead.Seal(dst, c.nextNonce(), plain, nil)
	return out, c.advance()
}

// open appends the plaintext of a sealed frame to dst. To open a frame in place, dst is
// frame[:0].
func (c *frameCipher) open(dst, frame []byte) ([]byte, error) {
	out, err := c.aead.Open(dst, c.nextNonce(), frame, nil)
	if err != nil {
		return nil, errBadFrame
	}
	return out, c.advance()
}

// nextNonce returns the nonce of the next frame. Nonces are a counter, so a frame that
// is dropped, repeated or reordered does not open on the receiving side.
func (c *frameCipher) nextNonce() []byte {
	binary.BigEndian.PutUint64(c.nonce[nonceSize-8:], c.count)
	return c.nonce[:]
}

// advance counts a frame. After rekeyAfter frames it replaces the key by one derived
// from it and starts the counter again. Both sides of a connection do this at the same
// frame, since frames arrive in the order they were sent.
func (c *frameCipher) advance() error {
	c.count++
	if c.count < c.rekeyAfter {
		return nil
	}
	next, err := hkdf.Key(sha512.New, c.key, nil, infoNextKey, keyLen)
	if err != nil {
		return err
	}
	aead, err := newAEAD(next)
	if err != nil {
		return err
	}
	clear(c.key)
	c.aead, c.key, c.count = aead, next, 0
	return nil
}

// session is a secured connection. It implements sec.SecureConn.
type session struct {
	conn   net.Conn
	reader *bufio.Reader // what is read from conn, in the handshake and after it

	localID   peer.ID
	remoteID  peer.ID
	remoteKey crypto.PubKey

	readLock sync.Mutex
	dec      *frameCipher
	rbuf     []byte // the frame that was read last
	queued   []byte // its plaintext which Read has not returned yet
	readErr  error  // the error after which nothing more is read

	writeLock sync.Mutex
	enc       *frameCipher
	wbuf      []byte
	writeErr  error // the error after which nothing more is written
}

// handshakeConn is what the handshake reads from and writes to: it reads through the
// buffered reader of the session, so that data which arrives right behind the last
// handshake message is not lost.
type handshakeConn struct {
	io.Reader
	io.Writer
}

// newSession runs the handshake on conn and returns the secured connection. If the
// handshake fails or ctx ends, conn is closed.
func newSession(ctx context.Context, conn net.Conn, prv *nodekey.PrivateKey, localID, expected peer.ID, initiator bool) (*session, error) {
	s := &session{
		conn:    conn,
		reader:  bufio.NewReader(conn),
		localID: localID,
	}

	// The handshake runs in a goroutine of its own, so that the end of ctx can
	// interrupt it by closing the connection.
	var (
		err  error
		done = make(chan struct{})
	)
	go func() {
		defer close(done)
		err = s.runHandshake(ctx, prv, expected, initiator)
	}()

	select {
	case <-done:
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return s, nil
	case <-ctx.Done():
		_ = conn.Close()
		// The handshake ends now that the connection is closed.
		<-done
		return nil, ctx.Err()
	}
}

func (s *session) runHandshake(ctx context.Context, prv *nodekey.PrivateKey, expected peer.ID, initiator bool) error {
	if deadline, ok := ctx.Deadline(); ok {
		if err := s.conn.SetDeadline(deadline); err == nil {
			// The deadline is that of the handshake only.
			defer func() { _ = s.conn.SetDeadline(time.Time{}) }()
		}
	}

	hc := handshakeConn{Reader: s.reader, Writer: s.conn}
	var (
		result secrets
		err    error
	)
	if initiator {
		result, err = runInitiator(hc, prv, expected)
	} else {
		result, err = runRecipient(hc, prv, expected)
	}
	if err != nil {
		return err
	}

	if s.enc, err = newFrameCipher(result.egressKey); err != nil {
		return err
	}
	if s.dec, err = newFrameCipher(result.ingressKey); err != nil {
		return err
	}
	if s.remoteKey, err = libp2pkey.FromNodePublicKey(result.remote); err != nil {
		return err
	}
	s.remoteID = result.remoteID
	return nil
}

// Read reads data from the connection. A frame which does not fit into buf is returned
// over several calls.
func (s *session) Read(buf []byte) (int, error) {
	s.readLock.Lock()
	defer s.readLock.Unlock()

	if len(s.queued) > 0 {
		n := copy(buf, s.queued)
		s.queued = s.queued[n:]
		return n, nil
	}
	if s.readErr != nil {
		return 0, s.readErr
	}
	if len(buf) == 0 {
		return 0, nil
	}
	plain, started, err := s.readFrame()
	if err != nil {
		// What follows a frame that did not arrive whole or did not open can't be
		// read either. An error before the first byte of a frame, such as a read
		// deadline that passed while the connection was idle, loses nothing.
		if started {
			s.readErr = err
		}
		return 0, err
	}
	n := copy(buf, plain)
	s.queued = plain[n:]
	return n, nil
}

// readFrame reads the next frame and returns its plaintext, which is valid until the
// next call. If it fails, started tells whether any part of the frame had been read.
func (s *session) readFrame() (plain []byte, started bool, err error) {
	var prefix [lengthPrefixLen]byte
	if n, err := io.ReadFull(s.reader, prefix[:]); err != nil {
		return nil, n > 0, err
	}
	size := int(binary.BigEndian.Uint16(prefix[:])) // lint:ignore uintcast -- A 16-bit length fits in an int.
	if size <= tagLen {
		// Write sends no frame without data.
		return nil, true, errEmptyFrame
	}
	if cap(s.rbuf) < size {
		s.rbuf = make([]byte, size)
	}
	frame := s.rbuf[:size]
	if _, err := io.ReadFull(s.reader, frame); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, true, err
	}
	plain, err = s.dec.open(frame[:0], frame)
	return plain, true, err
}

// Write sends data on the connection, in as many frames as it takes.
func (s *session) Write(data []byte) (int, error) {
	s.writeLock.Lock()
	defer s.writeLock.Unlock()

	if s.writeErr != nil {
		return 0, s.writeErr
	}
	written := 0
	for written < len(data) {
		end := min(written+maxPlaintextSize, len(data))
		if need := lengthPrefixLen + (end - written) + tagLen; cap(s.wbuf) < need {
			s.wbuf = make([]byte, need)
		}
		frame, err := s.enc.seal(s.wbuf[:lengthPrefixLen], data[written:end])
		if err == nil {
			binary.BigEndian.PutUint16(frame, uint16(len(frame)-lengthPrefixLen)) // #nosec G115 -- at most maxFrameSize
			_, err = s.conn.Write(frame)
		}
		if err != nil {
			// The frame counter has moved on: a frame which was not sent whole
			// leaves the two sides out of step.
			s.writeErr = err
			return written, err
		}
		written = end
	}
	return written, nil
}

// Close closes the connection.
func (s *session) Close() error {
	return s.conn.Close()
}

// LocalAddr returns the local address of the connection.
func (s *session) LocalAddr() net.Addr {
	return s.conn.LocalAddr()
}

// RemoteAddr returns the remote address of the connection.
func (s *session) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

// SetDeadline sets the deadline of reads and writes.
func (s *session) SetDeadline(t time.Time) error {
	return s.conn.SetDeadline(t)
}

// SetReadDeadline sets the deadline of reads.
func (s *session) SetReadDeadline(t time.Time) error {
	return s.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the deadline of writes.
func (s *session) SetWriteDeadline(t time.Time) error {
	return s.conn.SetWriteDeadline(t)
}

// LocalPeer returns the ID of the local peer.
func (s *session) LocalPeer() peer.ID {
	return s.localID
}

// RemotePeer returns the ID of the remote peer, which the handshake has proven.
func (s *session) RemotePeer() peer.ID {
	return s.remoteID
}

// RemotePublicKey returns the public key of the remote peer.
func (s *session) RemotePublicKey() crypto.PubKey {
	return s.remoteKey
}

// ConnState returns the state of the connection. The handshake does not choose a
// stream multiplexer; the two sides agree on one over the secured connection.
func (s *session) ConnState() network.ConnectionState {
	return network.ConnectionState{}
}
