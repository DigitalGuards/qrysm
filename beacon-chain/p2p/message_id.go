package p2p

import (
	"crypto/sha512"

	pubsubpb "github.com/libp2p/go-libp2p-pubsub/pb"
	"github.com/theQRL/qrysm/beacon-chain/p2p/encoder"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	"github.com/theQRL/qrysm/math"
	"github.com/theQRL/qrysm/network/forks"
)

// msgIDSize is the size of a message ID in bytes. The ID is a whole SHA-512 hash, which
// gives 256 bits of security against two messages with the same ID.
const msgIDSize = sha512.Size

// invalidMsgID returns the ID of a message for which no ID can be computed.
func invalidMsgID() string {
	msg := make([]byte, msgIDSize)
	copy(msg, "invalid")
	return bytesutil.UnsafeCastToString(msg)
}

// MsgID is a content addressable ID function.
//
// The ID is derived as the Ethereum Beacon Chain spec defines it, except that it is the
// whole SHA-512 hash, 64 bytes, in place of the first 20 bytes of the SHA-256 hash. See
// postAltairMsgID for the data which is hashed.
func MsgID(genesisValidatorsRoot []byte, pmsg *pubsubpb.Message) string {
	if pmsg == nil || pmsg.Data == nil || pmsg.Topic == nil {
		// Impossible condition that should
		// never be hit.
		return invalidMsgID()
	}
	digest, err := ExtractGossipDigest(*pmsg.Topic)
	if err != nil {
		// Impossible condition that should
		// never be hit.
		return invalidMsgID()
	}
	_, fEpoch, err := forks.RetrieveForkDataFromDigest(digest, genesisValidatorsRoot)
	if err != nil {
		// Impossible condition that should
		// never be hit.
		return invalidMsgID()
	}

	return postAltairMsgID(pmsg, fEpoch)
}

// The message-id incorporates the message topic along with the message data. These are fields of the Message Protobuf, and
// interpreted as empty byte strings if missing. The message-id is the following 64 byte value computed from the message:
//
// If message.data has a valid snappy decompression, set message-id to the SHA512 hash of the concatenation of
// the following data: MESSAGE_DOMAIN_VALID_SNAPPY, the length of the topic byte string (encoded as little-endian uint64), the topic
// byte string, and the snappy decompressed message data: i.e. SHA512(MESSAGE_DOMAIN_VALID_SNAPPY + uint_to_bytes(uint64(len(message.topic)))
// + message.topic + snappy_decompress(message.data)). Otherwise, set message-id to the SHA512 hash of the concatenation
// of the following data: MESSAGE_DOMAIN_INVALID_SNAPPY, the length of the topic byte string (encoded as little-endian uint64),
// the topic byte string, and the raw message data: i.e. SHA512(MESSAGE_DOMAIN_INVALID_SNAPPY + uint_to_bytes(uint64(len(message.topic))) + message.topic + message.data).
func postAltairMsgID(pmsg *pubsubpb.Message, fEpoch primitives.Epoch) string {
	topic := *pmsg.Topic
	topicLen := len(topic)
	topicLenBytes := bytesutil.Uint64ToBytesLittleEndian(uint64(topicLen)) // topicLen cannot be negative

	gossipPubSubSize := params.BeaconNetworkConfig().GossipMaxSize

	// Reject oversized compressed frames before doing any snappy work. Any
	// payload that could legally decompress to <= GossipMaxSize fits within
	// the snappy worst-case bound — anything larger cannot be a valid gossip
	// message and is therefore treated as an invalid-snappy frame.
	if encoder.MaxGossipCompressedSize > 0 && len(pmsg.Data) > encoder.MaxGossipCompressedSize {
		return invalidMsgID()
	}

	decodedData, err := encoder.DecodeSnappy(pmsg.Data, gossipPubSubSize)
	if err != nil {
		totalLength, err := math.AddInt(
			len(params.BeaconNetworkConfig().MessageDomainValidSnappy),
			len(topicLenBytes),
			topicLen,
			len(pmsg.Data),
		)
		if err != nil {
			log.WithError(err).Error("Failed to sum lengths of message domain and topic")
			// should never happen
			return invalidMsgID()
		}
		if uint64(totalLength) > gossipPubSubSize {
			// this should never happen
			return invalidMsgID()
		}
		combinedData := make([]byte, 0, totalLength)
		combinedData = append(combinedData, params.BeaconNetworkConfig().MessageDomainInvalidSnappy[:]...)
		combinedData = append(combinedData, topicLenBytes...)
		combinedData = append(combinedData, topic...)
		combinedData = append(combinedData, pmsg.Data...)
		h := sha512.Sum512(combinedData)
		return bytesutil.UnsafeCastToString(h[:])
	}
	totalLength, err := math.AddInt(
		len(params.BeaconNetworkConfig().MessageDomainValidSnappy),
		len(topicLenBytes),
		topicLen,
		len(decodedData),
	)
	if err != nil {
		log.WithError(err).Error("Failed to sum lengths of message domain and topic")
		// should never happen
		return invalidMsgID()
	}
	combinedData := make([]byte, 0, totalLength)
	combinedData = append(combinedData, params.BeaconNetworkConfig().MessageDomainValidSnappy[:]...)
	combinedData = append(combinedData, topicLenBytes...)
	combinedData = append(combinedData, topic...)
	combinedData = append(combinedData, decodedData...)
	h := sha512.Sum512(combinedData)
	return bytesutil.UnsafeCastToString(h[:])
}
