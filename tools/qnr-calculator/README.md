# QNR Calculator

To generate the QNR of a node

```
 bazel run //tools/qnr-calculator:qnr-calculator -- --node-key <96 hex characters> --ipAddress 127.0.0.1 --udp-port 12000 --tcp-port 13000

```

`--node-key` is the node key of the node, the seed of a Falcon-1024 key. It is what the beacon node
reads from the file given with `--p2p-node-key`. The QNR is signed with it and holds its public half,
from which peers derive the node id and the peer id of the node.

This will generate a QNR from the given inputs of node key, ip address and ports. The signature of a
QNR is different each time it is made, so two runs with the same inputs do not print the same text.
Both are valid QNRs of the same node.

The output of the above command is one line that starts with `qnr:`. A QNR has about 6300 characters.
