# Bash Scripts

This subproject contains useful bash scripts for working with our repository. We have a simple tool that outputs coverage, a simple tool to check for gazelle requirements, update Go protobuf generated files, visibility rules tools for Bazel packages, and more.


## update-go-pbs.sh

This script generates the *.pb.go and *.pb.gw.go files from the *.proto files.
After running `update-go-pbs.sh` keep only the *.pb.go and *pb.gw.go for the protos that have changed before checking in.
*Note*: the generated files may not have imports correctly linted and will need to be fixed to remote associated errors. 

## go-patched.sh

This script runs the go command with the patches of `third_party/` applied which a program built
with the go command needs, see `third_party/README.md`. Use it in place of `go` to build or test
anything that starts a beacon node or creates a libp2p host:

```
hack/go-patched.sh build -o /tmp/beacon-chain ./cmd/beacon-chain
hack/go-patched.sh test ./beacon-chain/p2p/...
```
