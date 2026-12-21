package main

import (
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/go-qrl/p2p/discover"
	"github.com/theQRL/go-qrl/p2p/qnode"
	"github.com/theQRL/qrysm/network"
	_ "github.com/theQRL/qrysm/runtime/maxprocs"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

func TestMain(m *testing.M) {
	logrus.SetLevel(logrus.DebugLevel)
	logrus.SetOutput(io.Discard)

	m.Run()
}

func TestBootnode_OK(t *testing.T) {
	ipAddr, err := network.ExternalIPv4()
	require.NoError(t, err)
	privKey := extractPrivateKey()
	cfg := discover.Config{
		PrivateKey: privKey,
	}
	listener := createListener(ipAddr, 4000, cfg)
	defer listener.Close()

	cfg.PrivateKey = extractPrivateKey()
	bootNode, err := qnode.Parse(qnode.ValidSchemes, listener.Self().String())
	require.NoError(t, err)
	cfg.Bootnodes = []*qnode.Node{bootNode}
	listener2 := createListener(ipAddr, 4001, cfg)
	defer listener2.Close()

	// test that both the nodes have the other peer stored in their local table.
	listenerNode := listener.Self()
	listenerNode2 := listener2.Self()

	time.Sleep(1 * time.Second)

	nodes := listener.Lookup(listenerNode2.ID())
	assert.NotEqual(t, 0, len(nodes), "Length of nodes stored in table is not expected")
	assert.Equal(t, listenerNode2.ID(), nodes[0].ID())

	nodes = listener2.Lookup(listenerNode.ID())
	assert.NotEqual(t, 0, len(nodes), "Length of nodes stored in table is not expected")
	assert.Equal(t, listenerNode.ID(), nodes[0].ID())
}

func TestPrivateKey_ParsesCorrectly(t *testing.T) {
	privKey, err := nodekey.GenerateKey()
	require.NoError(t, err)
	*privateKey = fmt.Sprintf("%x", privKey.Seed())
	defer func() { *privateKey = "" }()

	extractedKey := extractPrivateKey()

	sig, err := extractedKey.Sign("test", []byte{'t', 'e', 's', 't'})
	require.NoError(t, err)

	isVerified := privKey.Public().Verify("test", []byte{'t', 'e', 's', 't'}, sig)
	assert.Equal(t, true, isVerified, "Unmarshalled key is not the same as the key that was given to the function")
	assert.Equal(t, qnode.PubkeyToID(privKey.Public()), qnode.PubkeyToID(extractedKey.Public()))
}
