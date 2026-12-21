// This binary is a simple rest API endpoint to calculate
// the QNR value of a node given its node key, private key, ip address and port.
package main

import (
	"encoding/hex"
	"flag"
	"net"

	"github.com/libp2p/go-libp2p/core/crypto"
	log "github.com/sirupsen/logrus"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/go-qrl/p2p/qnode"
	"github.com/theQRL/go-qrl/p2p/qnr"
	"github.com/theQRL/qrysm/beacon-chain/p2p"
	"github.com/theQRL/qrysm/io/file"
	_ "github.com/theQRL/qrysm/runtime/maxprocs"
)

var (
	nodeKey    = flag.String("node-key", "", "Hex encoded node key of discovery to sign the QNR with, the seed of a Falcon-1024 key as 96 hex characters")
	privateKey = flag.String("private", "", "Hex encoded libp2p Private key of the node, it signs for the node in the QNR")
	udpPort    = flag.Int("udp-port", 0, "UDP Port to use for calculation of QNR")
	tcpPort    = flag.Int("tcp-port", 0, "TCP Port to use for calculation of QNR")
	ipAddr     = flag.String("ipAddress", "", "IP to use in calculation of QNR")
	outfile    = flag.String("out", "", "Filepath to write QNR")
)

func main() {
	flag.Parse()

	if *nodeKey == "" {
		log.Fatal("No node key given")
	}
	if *privateKey == "" {
		log.Fatal("No private key given")
	}
	discKey, err := nodekey.HexToKey(*nodeKey)
	if err != nil {
		panic(err)
	}
	dst, err := hex.DecodeString(*privateKey)
	if err != nil {
		panic(err)
	}
	unmarshalledKey, err := crypto.UnmarshalSecp256k1PrivateKey(dst)
	if err != nil {
		panic(err)
	}

	if net.ParseIP(*ipAddr).To4() == nil {
		log.WithField("address", *ipAddr).Fatal("Invalid ipv4 address given")
	}

	if *udpPort == 0 {
		log.WithField("port", *udpPort).Fatal("Invalid udp port given")
		return
	}

	db, err := qnode.OpenDB("")
	if err != nil {
		log.WithError(err).Fatal("Could not open node's peer database")
		return
	}
	defer db.Close()

	// The record is signed with the node key. The libp2p key signs for the node in
	// the record, and peers derive the libp2p peer ID of the node from that.
	localNode := qnode.NewLocalNode(db, discKey)
	libp2pEntry, err := p2p.Libp2pKeyEntry(unmarshalledKey, localNode.ID())
	if err != nil {
		panic(err)
	}
	localNode.Set(libp2pEntry)
	ipEntry := qnr.IP(net.ParseIP(*ipAddr))
	udpEntry := qnr.UDP(*udpPort)
	localNode.Set(ipEntry)
	localNode.Set(udpEntry)
	if *tcpPort != 0 {
		tcpEntry := qnr.TCP(*tcpPort)
		localNode.Set(tcpEntry)
	}
	log.Info(localNode.Node().String())

	if *outfile != "" {
		err := file.WriteFile(*outfile, []byte(localNode.Node().String()))
		if err != nil {
			panic(err)
		}
		log.Infof("Wrote to %s", *outfile)
	}
}
