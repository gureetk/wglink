#!/bin/sh
# Builds release archives and .deb and .rpm packages for each Linux target
# into dist/, with checksums, third-party licenses and release notes from
# CHANGELOG.md.
#
# Each target has two builds. wglink is the default build, without the
# dashboard and the modules only it needs. wglink-ui is made with the ui
# build tag and has the dashboard (wglink ui). The binary is called wglink
# in both, and the wglink-ui package replaces the wglink one.
#
# The build is reproducible: the same commit gives the same files, byte for
# byte, wherever it is built. Every timestamp is the commit's, names are
# sorted, owners are root, modes are 0755 or 0644 whatever the checkout's
# umask, and it uses the Go version in .go-version (the go command downloads
# it if it isn't the one installed) and a pinned nfpm. It needs git, GNU tar
# and gzip.
#
# Usage: scripts/release.sh vX.Y.Z (run from a clean checkout of that tag)
# With SNAPSHOT=1, any version goes and the tag checks are skipped, for CI.
set -eu

# valid_version VERSION: whether VERSION is all of vMAJOR.MINOR.PATCH, with
# numbers that don't start with 0 unless they are 0, as Go module versions
# are. Nothing before or after it: no suffix, slash or newline.
valid_version() {
	case $1 in
	v*.*.*) ;;
	*) return 1 ;;
	esac
	v=${1#v}
	major=${v%%.*} v=${v#*.}
	minor=${v%%.*} patch=${v#*.}
	for n in "$major" "$minor" "$patch"; do
		case $n in
		'' | *[!0-9]* | 0?*) return 1 ;;
		esac
	done
}

tag=${1:-}
if ! valid_version "$tag"; then
	echo "usage: $0 vX.Y.Z" >&2
	exit 2
fi
version=${tag#v}
cd "$(dirname "$0")/.."

# The same environment for every build: byte order for sorting, and files
# readable by all but writable only by their owner.
LC_ALL=C
export LC_ALL
umask 022

# Every file in the archives and packages gets the commit's time. nfpm reads
# SOURCE_DATE_EPOCH itself.
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH

# The Go version releases are built with. The release workflow installs the
# same one.
GOTOOLCHAIN=go$(cat .go-version)
export GOTOOLCHAIN

# Build flags and experiments would change the binaries. None from the
# environment, and the build stops if go env -w set any.
unset GOFLAGS GOEXPERIMENT
for v in GOFLAGS GOEXPERIMENT; do
	if [ -n "$(go env "$v")" ]; then
		echo "$0: go env has $v=$(go env "$v"); remove it with go env -u $v" >&2
		exit 1
	fi
done

case $(tar --version 2>/dev/null) in
*'GNU tar'*) ;;
*)
	echo "$0 needs GNU tar, for archives that are the same on every build" >&2
	exit 1
	;;
esac
nfpm() {
	go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.48.0 "$@"
}

rm -rf dist
mkdir dist
go mod download

for build in wglink wglink-ui; do
	# The build tags, the package this build's package replaces, and the
	# first line of its description.
	case $build in
	wglink)
		tags='' other=wglink-ui
		summary='Connect Linux machines over WireGuard from one inventory file.'
		;;
	wglink-ui)
		tags=ui other=wglink
		summary='Connect Linux machines over WireGuard, with a terminal dashboard.'
		;;
	esac

	# Shell completions, the same for every target.
	mkdir "dist/$build.completions"
	for sh in bash fish zsh; do
		go run -tags "$tags" ./cmd/wglink completion "$sh" >"dist/$build.completions/wglink.$sh"
	done
	mv "dist/$build.completions/wglink.zsh" "dist/$build.completions/_wglink"

	# Licenses of the modules linked into this build's binary.
	for mod in $(GOOS=linux go list -deps -tags "$tags" -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}' ./cmd/wglink | sort -u); do
		dir=$(go list -m -f '{{.Dir}}' "${mod%@*}")
		printf '==== %s ====\n\n' "$mod"
		for f in "$dir"/LICENSE* "$dir"/NOTICE* "$dir"/COPYING*; do
			if [ -f "$f" ]; then cat "$f" && echo; fi
		done
	done >"dist/$build.THIRD_PARTY_LICENSES"

	for target in amd64 arm64 armv7; do
		goarch=$target goarm=
		if [ "$target" = armv7 ]; then goarch=arm goarm=7; fi
		name="${build}_${version}_linux_$target"
		mkdir "dist/$name"
		# No paths of this machine and no build id: the binary depends only
		# on the source, the tags and the Go version. GOAMD64 and GOARM64
		# are Go's defaults, set in case the environment has others.
		CGO_ENABLED=0 GOOS=linux GOARCH=$goarch GOARM=$goarm GOAMD64=v1 GOARM64=v8.0 \
			go build -tags "$tags" -trimpath -ldflags='-s -w -buildid=' -o "dist/$name/wglink" ./cmd/wglink
		# The go command records the tags in the binary: make sure each
		# build has its own.
		got=$(go version -m "dist/$name/wglink" | sed -n 's/^[[:space:]]*build[[:space:]]*-tags=//p')
		if [ "$got" != "$tags" ]; then
			echo "dist/$name/wglink was built with tags \"$got\", want \"$tags\"" >&2
			exit 1
		fi
		cp LICENSE README.md CHANGELOG.md "dist/$name/"
		cp "dist/$build.THIRD_PARTY_LICENSES" "dist/$name/THIRD_PARTY_LICENSES"
		cp -R "dist/$build.completions" "dist/$name/completions"
		# cp keeps the modes files have in the checkout, and git makes them
		# under the umask of whoever cloned it: 0600 under umask 077. The
		# archives and packages get the same modes from any checkout.
		chmod -R u=rwX,go=rX "dist/$name"
		# gzip -n leaves out the tar file's name and time.
		tar -C dist -cf "dist/$name.tar" --format=gnu --sort=name \
			--owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" "$name"
		gzip -n "dist/$name.tar"
		arch=$target
		if [ "$target" = armv7 ]; then arch=arm7; fi
		for packager in deb rpm; do
			NAME=$build OTHER=$other SUMMARY=$summary VERSION=$version ARCH=$arch DIR="dist/$name" \
				nfpm package --config packaging/nfpm.yaml --packager "$packager" --target dist/
		done
	done

	# The go command stamps the version from the tag; make sure it did.
	if [ "$(uname -m)" = x86_64 ] && [ "${SNAPSHOT:-}" != 1 ]; then
		got=$("dist/${build}_${version}_linux_amd64/wglink" version)
		if [ "$got" != "wglink version $tag" ]; then
			echo "built binary says \"$got\", want $tag; is the checkout clean and at the tag?" >&2
			exit 1
		fi
	fi
done

(cd dist && sha256sum ./*.tar.gz ./*.deb ./*.rpm | sed 's| \./| |' >SHA256SUMS)

# Release notes: this version's section of the changelog.
awk -v v="$version" '
	/^## / { inside = index($0, "[" v "]") > 0; next }
	/^\[[^]]*\]: / { inside = 0 }
	inside { print }
' CHANGELOG.md >dist/NOTES.md
if [ ! -s dist/NOTES.md ] && [ "${SNAPSHOT:-}" != 1 ]; then
	echo "CHANGELOG.md has no section for $version" >&2
	exit 1
fi
ls -l dist
