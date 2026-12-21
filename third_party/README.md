# Third Party Package Patching

This directory includes local patches to third party dependencies we use in Qrysm. Sometimes,
we need to make a small change to some dependency for ease of use in Qrysm without wanting
to maintain our own fork of the dependency ourselves. Our build tool, [Bazel](https://bazel.build)
allows us to include patches in a seamless manner based on simple diff rules.

This README outlines how patching works in Qrysm and an explanation of previously
created patches. 

**Given maintaining a patch can be difficult and tedious,
patches are NOT the recommended way of modifying dependencies in Qrysm 
unless really needed**

## Table of Contents

- [Prerequisites](#prerequisites)
- [Creating a Patch](#creating-a-patch)
- [Configuring Bazel](#configuring-bazel)
- [Patches and the go command](#patches-and-the-go-command)
- [Peer ID patches](#peer-id-patches)

## Prerequisites

**Bazel Installation:**
  - The latest release of [Bazel](https://docs.bazel.build/versions/master/install.html)
  - A modern UNIX operating system (MacOS included)

## Creating a Patch

To create a patch, we need an original version of a dependency which we will refer to as `a`
and the patched version referred to as `b`. 

```
cd /tmp
git clone https://github.com/someteam/somerepo a
git clone https://github.com/someteam/somerepo b && cd b
```
Then, make all your changes in `b` and finally create the diff of all your changes as follows:
```
cd ..
diff -ur --exclude=".git" a b > $GOPATH/src/github.com/theQRL/qrysm/third_party/YOURPATCH.patch
```

## Configuring Bazel

Next, tell Bazel about the patch by updating the dependency definition in `MODULE.bazel`.
Here's an example using a `go_deps.module_override`:

```
go_deps.module_override(
    patch_strip = 1,
    patches = ["//third_party:com_github_grpc_ecosystem_grpc_gateway_v2-googleapis.patch"],
    path = "github.com/grpc-ecosystem/grpc-gateway/v2",
)
```

Now, when used in Qrysm, the dependency you patched will have the patched modifications
when you run your code.

## Patches and the go command

Bazel is the only build tool that applies these patches by itself. The go command has no way to
patch a dependency: `go build` and `go test` use the modules as they were published. For most of
the patches this makes no difference to a program built with the go command, since they only
concern the Bazel build or code generation.

The [peer ID patches](#peer-id-patches) change how a node behaves, so a program built with the go
command needs them too. `hack/go-patched.sh` runs the go command with them: it copies the patched
modules out of the module cache, applies the patch files of this directory to the copies, and
runs go with a copy of `go.mod` which replaces the modules by the copies.

```
hack/go-patched.sh build -o /tmp/beacon-chain ./cmd/beacon-chain
hack/go-patched.sh test ./beacon-chain/p2p/...
```

A patch that the go command needs as well has to be listed in that script, next to its
`go_deps.module_override` in `MODULE.bazel`.

## Peer ID patches

- `com_github_libp2p_go_libp2p-peer-id-sha512.patch`
- `com_github_multiformats_go_multiaddr-peer-id-sha512.patch`

libp2p derives the peer ID of a node by hashing its public key with SHA-256, and go-multiaddr
accepts only such a peer ID in an address. With these patches the peer ID of a node is the SHA-512
hash of its public key: go-libp2p derives and reads it, go-multiaddr accepts it. Finding two keys
with the same peer ID then takes about 2^256 hash computations instead of 2^128. Such a peer ID
has 90 characters and starts with `8V`. Peer IDs with a SHA-256 hash, and those which hold a short
public key as it is, are still read.

Both patches have to be applied or neither. A program with only one of them, or with none, would
derive other peer IDs than the rest of the network and could not connect to it, so a beacon node
checks at start that it was built with both and does not start otherwise
(`libp2pkey.CheckPeerIDs` in `crypto/libp2pkey`).

When go-libp2p or go-multiaddr is updated, check that the patches still apply:

```
patch --dry-run -p1 -d "$(go list -m -f '{{.Dir}}' github.com/libp2p/go-libp2p)" < third_party/com_github_libp2p_go_libp2p-peer-id-sha512.patch
patch --dry-run -p1 -d "$(go list -m -f '{{.Dir}}' github.com/multiformats/go-multiaddr)" < third_party/com_github_multiformats_go_multiaddr-peer-id-sha512.patch
```
