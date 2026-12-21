# QNR Calculator

To generate the QNR of a node

```
 bazel run //tools/qnr-calculator:qnr-calculator -- --node-key <96 hex characters> --private <64 hex characters> --ipAddress 127.0.0.1 --udp-port 12000 --tcp-port 13000

```

`--node-key` is the node key of discovery of the node, the seed of a Falcon-1024 key. It is what the
beacon node reads from the file given with `--p2p-node-key`, and the QNR is signed with it.
`--private` is the libp2p private key of the node, what the beacon node reads from the file given
with `--p2p-priv-key`. It signs for the node in the QNR, and peers derive the peer id of the node
from that signature.

This will generate a QNR from the given inputs of node key, private key, ip address and ports. The
signature of a QNR is different each time it is made, so two runs with the same inputs do not print
the same text. Both are valid QNRs of the same node.

The output of the above command is one line that starts with `qnr:`. A QNR has about 6500 characters.
