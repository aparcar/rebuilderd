#!/bin/sh
# rebuilderd backend for Alpine: rebuild one aports origin with abuild and
# write every resulting .apk into $REBUILDERD_OUTDIR.
#
# Alpine records no build environment (no .buildinfo). The rebuild takes the
# aports commit, builddate and packager from the package's .PKGINFO, and the
# build dependencies the release's repositories carry *now*. A package whose
# build dependencies changed since the official build comes out BAD.
#
# A v2 .apk starts with a gzip stream holding Alpine's RSA signature, which a
# rebuild can't reproduce. Each rebuilt package therefore gets the signature
# stream of its published counterpart; all other bytes (control and data
# streams, which the signature covers) come from the rebuild and must match.
#
# $1  a published .apk of the job; the worker puts the job's other published
#     packages in the same directory
# $2  its URL, .../<release>/<repo>/<arch>/<file>.apk
set -eu

: "${REBUILDERD_OUTDIR:?must be set}"
INPUT=$(realpath "$1")
GRAFT=$(dirname "$(realpath "$0")")/alpine-graft-signature.py

dir=${2%%[?#]*}
dir=${dir%/*}
ARCH=${dir##*/}
dir=${dir%/*}
REPO=${dir##*/}
dir=${dir%/*}
RELEASE=${dir##*/}

# shortcut: builds in this container, so a worker only takes jobs of its own
# release and arch; build in a per-release root (abuild rootbld) to serve several
if ! grep -q "/$RELEASE/" /etc/apk/repositories; then
    echo "worker runs Alpine $(cat /etc/alpine-release), refusing a $RELEASE job" >&2
    exit 1
fi
if [ "$ARCH" != "$(apk --print-arch)" ]; then
    echo "worker builds $(apk --print-arch), refusing a $ARCH job" >&2
    exit 1
fi

pkginfo() {
    tar -xzOf "$INPUT" .PKGINFO 2>/dev/null | sed -n "s/^$1 = //p"
}
ORIGIN=$(pkginfo origin)
COMMIT=$(pkginfo commit)
BUILDDATE=$(pkginfo builddate)
PACKAGER=$(pkginfo packager)
case "$COMMIT" in
    *-dirty | "") echo "no clean aports commit in .PKGINFO: '$COMMIT'" >&2; exit 1 ;;
esac

echo "=== alpine rebuild ==="
echo "origin:    $REPO/$ORIGIN ($RELEASE, $ARCH)"
echo "commit:    $COMMIT"
echo "builddate: $BUILDDATE"

WORK=$(mktemp -d)
TRUSTED=
trap 'rm -rf "$WORK" ${TRUSTED:+"$TRUSTED"}' EXIT
# per-job HOME so the throwaway signing key and abuild.conf don't pile up
export HOME="$WORK"

# official builders run the release's current packages too. -U also caches the
# indexes, which abuild's dependency install reads (--no-cache would not)
apk upgrade -U

git init -q "$WORK/aports"
cd "$WORK/aports"
git fetch -q --depth 1 --filter=blob:none \
    https://gitlab.alpinelinux.org/alpine/aports.git "$COMMIT"
git sparse-checkout set "$REPO/$ORIGIN"
git -c advice.detachedHead=false checkout -q FETCH_HEAD

# throwaway key: abuild must sign, the signature is replaced below. Trusted for
# this job only, since abuild -r ends with `apk index`, which rejects packages
# signed by unknown keys
abuild-keygen -a -n
PUBKEY=$(echo "$HOME"/.abuild/*.rsa.pub)
TRUSTED=/etc/apk/keys/${PUBKEY##*/}
cp "$PUBKEY" "$TRUSTED"

cd "$REPO/$ORIGIN"
SOURCE_DATE_EPOCH="$BUILDDATE" ABUILD_LAST_COMMIT="$COMMIT" PACKAGER="$PACKAGER" \
    REPODEST="$WORK/packages" abuild -F -r

for apk in "$WORK/packages/$REPO"/*/*.apk; do
    name=${apk##*/}
    published="$(dirname "$INPUT")/$name"
    if [ -f "$published" ]; then
        python3 -I "$GRAFT" "$published" "$apk" "$REBUILDERD_OUTDIR/$name"
    else
        cp "$apk" "$REBUILDERD_OUTDIR/"
    fi
done
