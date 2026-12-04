#!/bin/sh
# rebuilderd backend for Alpine: rebuild one aports origin with abuild and
# write every resulting .apk into $REBUILDERD_OUTDIR.
#
# Alpine records no build environment (no .buildinfo). The rebuild takes the
# aports commit, builddate and packager from the package's .PKGINFO, and the
# build dependencies the release's repositories carry *now*. A package whose
# build dependencies changed since the official build comes out BAD. That
# includes abuild itself, whose version .PKGINFO records: only packages built
# with the abuild the release ships now can match.
#
# A v2 .apk starts with a gzip stream holding Alpine's RSA signature, which a
# rebuild can't reproduce. Each rebuilt package therefore gets the signature
# stream of its published counterpart; all other bytes (control and data
# streams, which the signature covers) come from the rebuild and must match.
#
# $1  a published .apk of the job; the worker puts the job's other published
#     packages in the same directory
# $2  its URL, .../<release>/<repo>/<arch>/<file>.apk
#
# Runs as root (dependency installs, trusting the throwaway key); abuild itself
# runs as an unprivileged user under fakeroot like on Alpine's builders, which
# .PKGINFO records ("# using fakeroot version ...").
set -eu
# file modes of the checkout end up in the packages; builders use 022
umask 022
BUILDER=builder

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
# indexes, which abuild's dependency install reads (--no-cache would not).
# `apk add` first drops a pin a previous job left on the toolchain
apk add -U abuild fakeroot su-exec
apk upgrade

# .PKGINFO records the abuild and fakeroot versions. With ALPINE_ARCHIVE set (an
# archive of every published version, <archive>/<release>/main/<arch>/<pkgname>/
# with directory listings), install the version that was published last before
# builddate.
# shortcut: pins only abuild and fakeroot, the rest of the toolchain stays
# current; build against a full snapshot at builddate if compilers differ next.
# The listing's times are taken as UTC and are when the archive first saw a
# file, so a version published just before builddate may be missed.
pin_at_builddate() {
    url="$ALPINE_ARCHIVE/$RELEASE/main/$ARCH/$1"
    file=$(wget -qO- "$url/" |
        sed -nE 's/.*href="([^"]+\.apk)".*class="m">([^<]+)<.*/\2|\1/p' |
        while IFS='|' read -r seen apk; do
            t=$(busybox date -u -D '%Y-%b-%d %H:%M:%S' -d "$seen" +%s)
            if [ "$t" -le "$BUILDDATE" ]; then echo "$t $apk"; fi
        done | sort -n | tail -n 1 | cut -d' ' -f2)
    if [ -z "$file" ]; then
        echo "no $1 in the archive before builddate, keeping the current one" >&2
        return
    fi
    wget -qO "$WORK/$file" "$url/$file"
    apk add "$WORK/$file"
}
if [ -n "${ALPINE_ARCHIVE:-}" ]; then
    pin_at_builddate abuild
    pin_at_builddate fakeroot
fi

git init -q "$WORK/aports"
cd "$WORK/aports"
git fetch -q --depth 1 --filter=blob:none \
    https://gitlab.alpinelinux.org/alpine/aports.git "$COMMIT"
git sparse-checkout set "$REPO/$ORIGIN"
git -c advice.detachedHead=false checkout -q FETCH_HEAD

# abuild group: may install build dependencies through the setuid abuild-apk
if ! id "$BUILDER" >/dev/null 2>&1; then
    adduser -D "$BUILDER"
    addgroup "$BUILDER" abuild
fi
chown -R "$BUILDER" "$WORK"
# su-exec keeps the environment but HOME (edge's busybox has no su)
as_builder() {
    su-exec "$BUILDER" env HOME="$WORK" sh -c "$1"
}

# throwaway key: abuild must sign, the signature is replaced below. Trusted for
# this job only, since abuild -r ends with `apk index`, which rejects packages
# signed by unknown keys
as_builder 'abuild-keygen -a -n'
# ~/.abuild before abuild 3.18, ~/.config/abuild since
PUBKEY=$(find "$HOME" -path "$WORK/aports" -prune -o -name '*.rsa.pub' -print)
TRUSTED=/etc/apk/keys/${PUBKEY##*/}
cp "$PUBKEY" "$TRUSTED"

cd "$REPO/$ORIGIN"
export SOURCE_DATE_EPOCH="$BUILDDATE" ABUILD_LAST_COMMIT="$COMMIT" \
    PACKAGER="$PACKAGER" REPODEST="$WORK/packages"
as_builder 'abuild -r'

for apk in "$WORK/packages/$REPO"/*/*.apk; do
    name=${apk##*/}
    published="$(dirname "$INPUT")/$name"
    if [ -f "$published" ]; then
        python3 -I "$GRAFT" "$published" "$apk" "$REBUILDERD_OUTDIR/$name"
    else
        cp "$apk" "$REBUILDERD_OUTDIR/"
    fi
done
