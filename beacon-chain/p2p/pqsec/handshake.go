package pqsec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"io"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/pkg/errors"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/go-qrllib/crypto/mlkem1024"
	"github.com/theQRL/qrysm/crypto/libp2pkey"
	"github.com/theQRL/qrysm/crypto/rand"
)

// Sizes of the handshake and of the framing.
const (
	nonceLen  = 32 // handshake nonce
	keyLen    = 32 // AES-256 key
	tagLen    = 16 // AES-GCM authentication tag
	nonceSize = 12 // AES-GCM nonce

	// lengthPrefixLen is the size of the length in front of every handshake message
	// and every frame.
	lengthPrefixLen = 2

	helloSize = nonceLen + nodekey.KEMPublicKeySize
	ackSize   = nonceLen + nodekey.KEMCiphertextSize

	// An identity message is a public key and a signature, sealed.
	minIdentitySize = nodekey.PublicKeySize + 1 + tagLen
	maxIdentitySize = nodekey.PublicKeySize + nodekey.MaxSignatureSize + tagLen
)

// Labels and signature domains of the handshake. Every hash and every key is derived
// under a label of its own, and the two sides sign under different domains, so that no
// value computed for one purpose can stand in for another.
const (
	labelHandshake = "qrysm pqsec v1 handshake"
	labelRecipient = "qrysm pqsec v1 recipient identity"
	labelInitiator = "qrysm pqsec v1 initiator identity"
	labelSession   = "qrysm pqsec v1 session"

	infoHandshakeKeys = "qrysm pqsec v1 handshake keys"
	infoSessionKeys   = "qrysm pqsec v1 session keys"
	infoNextKey       = "qrysm pqsec v1 next frame key"

	sigDomainRecipient = "qrysm pqsec v1 recipient"
	sigDomainInitiator = "qrysm pqsec v1 initiator"
)

var (
	errHandshakeMsgSize = errors.New("handshake message has the wrong size")
	errBadIdentity      = errors.New("can't open identity message")
	errBadSignature     = errors.New("invalid handshake signature")
	errNoDecapsulation  = errors.New("invalid ML-KEM ciphertext")
)

// secrets is the outcome of a handshake: the key for the frames which are sent, the key
// for the frames which are received, and the proven identity of the remote side.
type secrets struct {
	egressKey, ingressKey []byte
	remote                *nodekey.PublicKey
	remoteID              peer.ID
}

// runRecipient runs the handshake on the listening side of a connection. If expected is
// not empty, the handshake only succeeds with that peer.
func runRecipient(conn io.ReadWriter, prv *nodekey.PrivateKey, expected peer.ID) (s secrets, err error) {
	// Read the hello message and answer its key agreement.
	helloPacket, hello, err := readPacket(conn, helloSize, helloSize)
	if err != nil {
		return s, err
	}
	kemKey, err := mlkem1024.NewEncapsulationKey(hello[nonceLen:])
	if err != nil {
		return s, errors.Wrap(err, "invalid ML-KEM key in hello message")
	}
	secret, ciphertext, err := kemKey.Encapsulate()
	if err != nil {
		return s, err
	}
	defer clear(secret)

	ack := make([]byte, nonceLen, ackSize)
	if _, err := rand.NewGenerator().Read(ack); err != nil {
		return s, err
	}
	ackPacket, err := newPacket(append(ack, ciphertext...))
	if err != nil {
		return s, err
	}
	recipientKey, initiatorKey, err := handshakeKeys(secret, helloPacket, ackPacket)
	if err != nil {
		return s, err
	}

	// Prove the local identity. The ack and the identity message go out together.
	pubkey := prv.Public().Bytes()
	sig, err := prv.Sign(sigDomainRecipient, transcriptHash(labelRecipient, helloPacket, ackPacket, pubkey))
	if err != nil {
		return s, err
	}
	identityPacket, err := sealIdentity(recipientKey, pubkey, sig)
	if err != nil {
		return s, err
	}
	if _, err := conn.Write(append(append([]byte(nil), ackPacket...), identityPacket...)); err != nil {
		return s, err
	}

	// Read and check the identity of the initiator.
	confirmPacket, remote, remoteSig, err := readIdentity(initiatorKey, conn)
	if err != nil {
		return s, err
	}
	remoteID, err := libp2pkey.PeerID(remote)
	if err != nil {
		return s, err
	}
	if expected != "" && remoteID != expected {
		return s, sec.ErrPeerIDMismatch{Expected: expected, Actual: remoteID}
	}
	th := transcriptHash(labelInitiator, helloPacket, ackPacket, identityPacket, pubkey, remote.Bytes())
	if !remote.Verify(sigDomainInitiator, th, remoteSig) {
		return s, errBadSignature
	}

	recipientKey, initiatorKey, err = sessionKeys(secret, helloPacket, ackPacket, identityPacket, confirmPacket)
	if err != nil {
		return s, err
	}
	return secrets{egressKey: recipientKey, ingressKey: initiatorKey, remote: remote, remoteID: remoteID}, nil
}

// runInitiator runs the handshake on the dialing side of a connection. If expected is
// not empty, the handshake only succeeds with that peer.
func runInitiator(conn io.ReadWriter, prv *nodekey.PrivateKey, expected peer.ID) (s secrets, err error) {
	// Send the hello message with a key made for this handshake.
	kemKey, err := mlkem1024.GenerateKey()
	if err != nil {
		return s, err
	}
	defer kemKey.Zeroize()

	hello := make([]byte, nonceLen, helloSize)
	if _, err := rand.NewGenerator().Read(hello); err != nil {
		return s, err
	}
	helloPacket, err := newPacket(append(hello, kemKey.EncapsulationKey().Bytes()...))
	if err != nil {
		return s, err
	}
	if _, err := conn.Write(helloPacket); err != nil {
		return s, err
	}

	// Read the ack and complete the key agreement.
	ackPacket, ack, err := readPacket(conn, ackSize, ackSize)
	if err != nil {
		return s, err
	}
	secret, err := kemKey.Decapsulate(ack[nonceLen:])
	if err != nil {
		return s, errNoDecapsulation
	}
	defer clear(secret)
	recipientKey, initiatorKey, err := handshakeKeys(secret, helloPacket, ackPacket)
	if err != nil {
		return s, err
	}

	// Read and check the identity of the recipient. It must be the peer that was
	// dialed, and it must have signed this handshake. Only then is the local
	// identity sent.
	identityPacket, remote, remoteSig, err := readIdentity(recipientKey, conn)
	if err != nil {
		return s, err
	}
	remoteID, err := libp2pkey.PeerID(remote)
	if err != nil {
		return s, err
	}
	if expected != "" && remoteID != expected {
		return s, sec.ErrPeerIDMismatch{Expected: expected, Actual: remoteID}
	}
	th := transcriptHash(labelRecipient, helloPacket, ackPacket, remote.Bytes())
	if !remote.Verify(sigDomainRecipient, th, remoteSig) {
		return s, errBadSignature
	}

	pubkey := prv.Public().Bytes()
	th = transcriptHash(labelInitiator, helloPacket, ackPacket, identityPacket, remote.Bytes(), pubkey)
	sig, err := prv.Sign(sigDomainInitiator, th)
	if err != nil {
		return s, err
	}
	confirmPacket, err := sealIdentity(initiatorKey, pubkey, sig)
	if err != nil {
		return s, err
	}
	if _, err := conn.Write(confirmPacket); err != nil {
		return s, err
	}

	recipientKey, initiatorKey, err = sessionKeys(secret, helloPacket, ackPacket, identityPacket, confirmPacket)
	if err != nil {
		return s, err
	}
	return secrets{egressKey: initiatorKey, ingressKey: recipientKey, remote: remote, remoteID: remoteID}, nil
}

// handshakeKeys derives the keys that protect the two identity messages. The first key
// is the recipient's, the second the initiator's.
func handshakeKeys(secret, helloPacket, ackPacket []byte) (recipient, initiator []byte, err error) {
	return deriveKeys(secret, transcriptHash(labelHandshake, helloPacket, ackPacket), infoHandshakeKeys)
}

// sessionKeys derives the keys that protect the frames. The first key encrypts what the
// recipient sends, the second what the initiator sends.
func sessionKeys(secret, helloPacket, ackPacket, identityPacket, confirmPacket []byte) (recipient, initiator []byte, err error) {
	th := transcriptHash(labelSession, helloPacket, ackPacket, identityPacket, confirmPacket)
	return deriveKeys(secret, th, infoSessionKeys)
}

// deriveKeys derives two keys from the shared secret with HKDF-SHA-512.
func deriveKeys(secret, salt []byte, info string) (first, second []byte, err error) {
	keys, err := hkdf.Key(sha512.New, secret, salt, info, 2*keyLen)
	if err != nil {
		return nil, nil, err
	}
	return keys[:keyLen:keyLen], keys[keyLen:], nil
}

// transcriptHash hashes the given parts of the handshake under a label. The label and
// every part are written with their length in front, so that two different sequences
// of parts never give the same hash input.
func transcriptHash(label string, parts ...[]byte) []byte {
	h := sha512.New()
	var length [4]byte
	write := func(b []byte) {
		binary.BigEndian.PutUint32(length[:], uint32(len(b))) // #nosec G115 -- the parts are handshake messages and keys of a few kB
		h.Write(length[:])
		h.Write(b)
	}
	write([]byte(label))
	for _, part := range parts {
		write(part)
	}
	return h.Sum(nil)
}

// newPacket returns a handshake packet: the content with its two-byte length in front.
func newPacket(content []byte) ([]byte, error) {
	if len(content) > maxIdentitySize {
		return nil, errHandshakeMsgSize
	}
	packet := make([]byte, lengthPrefixLen, lengthPrefixLen+len(content))
	binary.BigEndian.PutUint16(packet, uint16(len(content))) // #nosec G115 -- checked against maxIdentitySize above
	return append(packet, content...), nil
}

// readPacket reads one handshake packet whose content has between minSize and maxSize
// bytes. It returns the whole packet, which goes into the transcript, and the content.
func readPacket(r io.Reader, minSize, maxSize int) (packet, content []byte, err error) {
	var prefix [lengthPrefixLen]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, nil, err
	}
	size := int(binary.BigEndian.Uint16(prefix[:])) // lint:ignore uintcast -- A 16-bit length fits in an int.
	if size < minSize || size > maxSize {
		return nil, nil, errHandshakeMsgSize
	}
	packet = make([]byte, lengthPrefixLen+size)
	copy(packet, prefix[:])
	if _, err := io.ReadFull(r, packet[lengthPrefixLen:]); err != nil {
		return nil, nil, err
	}
	return packet, packet[lengthPrefixLen:], nil
}

// sealIdentity returns an identity packet: the public key and the signature of the
// sender, sealed with the given key.
func sealIdentity(key, pubkey, sig []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	plain := append(append(make([]byte, 0, len(pubkey)+len(sig)), pubkey...), sig...)
	// The key is used for this one message, so the nonce is constant.
	return newPacket(aead.Seal(nil, make([]byte, nonceSize), plain, nil))
}

// readIdentity reads an identity packet and opens it with the given key.
func readIdentity(key []byte, r io.Reader) (packet []byte, pubkey *nodekey.PublicKey, sig []byte, err error) {
	packet, content, err := readPacket(r, minIdentitySize, maxIdentitySize)
	if err != nil {
		return nil, nil, nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, nil, nil, err
	}
	// The key is used for this one message, so the nonce is constant.
	plain, err := aead.Open(nil, make([]byte, nonceSize), content, nil)
	if err != nil {
		return nil, nil, nil, errBadIdentity
	}
	pubkey, err = nodekey.ParsePublicKey(plain[:nodekey.PublicKeySize])
	if err != nil {
		return nil, nil, nil, errors.Wrap(err, "invalid public key in identity message")
	}
	return packet, pubkey, plain[nodekey.PublicKeySize:], nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
