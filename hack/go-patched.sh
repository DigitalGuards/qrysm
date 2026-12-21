#!/bin/bash
# Runs the go command with the patches applied which Qrysm needs in its dependencies.
#
# Bazel applies the patches of third_party/ through MODULE.bazel. The go command has no
# way to patch a dependency: a plain "go build" uses the modules as they were published.
# A node built that way derives 256-bit peer IDs and refuses to start, see
# crypto/libp2pkey. This script gives the go command the patched modules. It copies each
# of the modules listed below out of the module cache, applies its patch to the copy,
# and runs go with a copy of go.mod which replaces the module by the patched copy.
#
# Usage: hack/go-patched.sh <arguments of the go command>
#
#   hack/go-patched.sh build -o /tmp/beacon-chain ./cmd/beacon-chain
#   hack/go-patched.sh test ./beacon-chain/p2p/...
#
# The copies are kept in $QRYSM_PATCHED_DIR, which is
# ${XDG_CACHE_HOME:-$HOME/.cache}/qrysm-patched if it is not set: one directory for
# every module version and patch, made when it is first needed. The repository, its
# go.mod and the module cache are not changed. If GOFLAGS names a module file with
# -modfile, that file is the one the copy is made of.

set -euo pipefail

# The patched modules: module path and patch file in third_party/. MODULE.bazel lists
# the same patches for Bazel.
patches=(
    "github.com/libp2p/go-libp2p com_github_libp2p_go_libp2p-peer-id-sha512.patch"
    "github.com/multiformats/go-multiaddr com_github_multiformats_go_multiaddr-peer-id-sha512.patch"
)

die() {
    echo "go-patched: $*" >&2
    exit 1
}

if [ $# -eq 0 ]; then
    die "usage: $0 <arguments of the go command>"
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cache=${QRYSM_PATCHED_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/qrysm-patched}

if command -v sha256sum > /dev/null; then
    sha256() { sha256sum | cut -c1-16; }
else
    sha256() { shasum -a 256 | cut -c1-16; }
fi

# The module file the build would use, and the other flags of GOFLAGS.
base_mod=$root/go.mod
flags=""
for flag in ${GOFLAGS:-}; do
    case $flag in
        -modfile=*) base_mod=${flag#-modfile=} ;;
        *) flags="$flags$flag " ;;
    esac
done
case $base_mod in
    /*) ;;
    *) base_mod=$PWD/$base_mod ;;
esac
[ -f "$base_mod" ] || die "no module file $base_mod"

# go_base runs the go command in the repository with the unpatched module file.
go_base() {
    (cd "$root" && GOFLAGS="$flags-modfile=$base_mod" go "$@")
}

mkdir -p "$cache"
tmp=""
cleanup() {
    # Only what this run has made itself is removed.
    if [ -n "$tmp" ] && [ -e "$tmp" ]; then
        chmod -R u+w "$tmp" 2> /dev/null || true
        rm -rf "$tmp"
    fi
}
trap cleanup EXIT

replacements=()
for entry in "${patches[@]}"; do
    read -r module patch <<< "$entry"
    patch_file=$root/third_party/$patch
    [ -f "$patch_file" ] || die "no patch file $patch_file"

    query='{{.Version}}|{{.Dir}}|{{if .Replace}}replaced{{end}}'
    IFS='|' read -r version dir replaced <<< "$(go_base list -m -f "$query" "$module")"
    if [ -n "$replaced" ]; then
        die "$module is replaced in $base_mod, so the patch $patch can't be applied to it"
    fi
    if [ -z "$dir" ]; then
        go_base mod download "$module"
        IFS='|' read -r version dir replaced <<< "$(go_base list -m -f "$query" "$module")"
    fi
    [ -n "$version" ] && [ -d "$dir" ] || die "can't find the source of $module"

    dest=$cache/$(echo "$module" | tr '/' '_')-$version-$(sha256 < "$patch_file")
    if [ ! -d "$dest" ]; then
        # The copy is made beside its place and moved there when it is whole, so that
        # a directory which exists is always a complete one.
        tmp=$(mktemp -d "$cache/tmp.XXXXXX")
        cp -R "$dir" "$tmp/src"
        chmod -R u+w "$tmp/src"
        patch -s -p1 -d "$tmp/src" < "$patch_file" || die "$patch does not apply to $module $version"
        if ! mv -T "$tmp/src" "$dest" 2> /dev/null; then
            # Another run has made the copy in the meantime, or mv knows no -T.
            [ -d "$dest" ] || mv "$tmp/src" "$dest"
        fi
        cleanup
        tmp=""
    fi
    replacements+=("$module=$dest")
done

# The module file with the replacements, and its go.sum beside it.
mod_dir=$cache/modfiles/$(printf '%s' "$base_mod" | sha256)
mkdir -p "$mod_dir"
tmp=$(mktemp -d "$mod_dir/tmp.XXXXXX")
cp "$base_mod" "$tmp/go.mod"
chmod u+w "$tmp/go.mod"
for replacement in "${replacements[@]}"; do
    GOFLAGS="" go mod edit -replace "$replacement" "$tmp/go.mod"
done
mv -f "$tmp/go.mod" "$mod_dir/go.mod"
if [ -f "${base_mod%.mod}.sum" ]; then
    cp "${base_mod%.mod}.sum" "$tmp/go.sum"
    chmod u+w "$tmp/go.sum"
    mv -f "$tmp/go.sum" "$mod_dir/go.sum"
fi
cleanup
tmp=""
trap - EXIT

export GOFLAGS="$flags-modfile=$mod_dir/go.mod"
exec go "$@"
