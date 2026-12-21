// This binary is a simple rest API endpoint to calculate
// the QNR value of a node given its node key, ip address and port.
package main

import (
	"flag"
	"net"

	log "github.com/sirupsen/logrus"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/go-qrl/p2p/qnode"
	"github.com/theQRL/go-qrl/p2p/qnr"
	"github.com/theQRL/qrysm/io/file"
	_ "github.com/theQRL/qrysm/runtime/maxprocs"
)

var (
	nodeKey = flag.String("node-key", "", "Hex encoded node key to sign the QNR with, the seed of a Falcon-1024 key as 96 hex characters")
	udpPort = flag.Int("udp-port", 0, "UDP Port to use for calculation of QNR")
	tcpPort = flag.Int("tcp-port", 0, "TCP Port to use for calculation of QNR")
	ipAddr  = flag.String("ipAddress", "", "IP to use in calculation of QNR")
	outfile = flag.String("out", "", "Filepath to write QNR")
)

func main() {
	flag.Parse()

	if *nodeKey == "" {
		log.Fatal("No node key given")
	}
	discKey, err := nodekey.HexToKey(*nodeKey)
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

	// The record is signed with the node key and holds its public half, from which
	// peers derive the node ID and the libp2p peer ID of the node.
	localNode := qnode.NewLocalNode(db, discKey)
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
