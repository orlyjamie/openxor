#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds openxor's release files exactly the way .github/workflows/release.yml does, so
# anyone can rebuild a release on their own computer and check they get the same bytes.
# Run it from the top folder of the openxor source code. It needs bash and Go; on Windows,
# use Git Bash.
#
#   scripts/release.sh build VERSION FOLDER
#       Builds openxor VERSION for macOS, Windows and Linux, each for Intel/AMD and ARM
#       processors, into FOLDER (which must be new or empty), then writes FOLDER/SHA256SUMS,
#       the fingerprint of every file.
#
#   scripts/release.sh compare FOLDER FOLDER [FOLDER...]
#       Fails unless every FOLDER holds the same files with byte-for-byte identical contents.
#
#   scripts/release.sh manifest FOLDER VERSION TAG COMMIT DATE
#       Writes FOLDER/release.json: the list of files, sizes and fingerprints that the
#       download section of openxor.com shows. DATE is the commit's own date, as
#       git show -s --format=%cs COMMIT prints it, which is what the release workflow uses,
#       so release.json comes out the same whenever it is written.
#
#   scripts/release.sh go-version
#       Prints the Go version releases are built with: the one named in go.mod.
#
# To check a release yourself, for example 0.1.0, download its SHA256SUMS file, then:
#
#   git clone https://github.com/orlyjamie/openxor && cd openxor && git checkout v0.1.0
#   scripts/release.sh build 0.1.0 rebuilt
#   diff rebuilt/SHA256SUMS ~/Downloads/SHA256SUMS && echo "identical to the release"

set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true # bash 4.4 and later; macOS's own bash 3.2 lacks it
export LC_ALL=C

# Every release file, in the order the website lists them.
targets="darwin/arm64 darwin/amd64 windows/amd64 windows/arm64 linux/amd64 linux/arm64"

# 1.2.3, or a test version such as 1.2.3-rc.1, with no "v" in front.
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'

die() {
	echo "release.sh: $*" >&2
	exit 1
}

usage() {
	# Print the explanation at the top of this file.
	awk 'NR > 2 && /^#/ { sub(/^# ?/, ""); print; next } NR > 2 { exit }' "$0" >&2
	exit 2
}

in_source_folder() {
	[ -f go.mod ] && [ "$(awk '$1 == "module" { print $2; exit }' go.mod)" = "openxor.com" ] ||
		die "run this from the top folder of the openxor source code"
}

# The Go toolchain name for releases: go.mod's toolchain line if it has one, else its go line.
go_version() {
	in_source_folder
	local v
	v="$(awk '$1 == "toolchain" { print $2; exit }' go.mod)"
	[ -n "$v" ] || v="go$(awk '$1 == "go" { print $2; exit }' go.mod)"
	[[ "$v" =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
		die "go.mod must name an exact Go version such as 1.26.0, so every build uses the same one (found ${v#go})"
	echo "$v"
}

file_name() { # VERSION GOOS GOARCH
	local ext=""
	[ "$2" = windows ] && ext=".exe"
	echo "openxor-$1-$2-$3$ext"
}

# How the website names each operating system and processor, as "os|processor".
labels() { # GOOS GOARCH
	case "$1/$2" in
	darwin/arm64) echo "macOS|Apple silicon" ;;
	darwin/amd64) echo "macOS|Intel" ;;
	windows/amd64) echo "Windows|x64" ;;
	windows/arm64) echo "Windows|arm64" ;;
	linux/amd64) echo "Linux|x64" ;;
	linux/arm64) echo "Linux|arm64" ;;
	*) die "no website name for $1/$2" ;;
	esac
}

sha256_of() { # FILE
	local out
	if command -v sha256sum >/dev/null 2>&1; then
		out="$(sha256sum <"$1")"
	else
		out="$(shasum -a 256 <"$1")"
	fi
	out="${out%% *}"
	[[ "$out" =~ ^[0-9a-f]{64}$ ]] || die "could not compute the SHA-256 of $1"
	echo "$out"
}

# The contents SHA256SUMS should have for the openxor files in FOLDER, sorted by name.
sums_of() { # FOLDER
	local f h
	for f in "$1"/openxor-*; do
		[ -f "$f" ] || die "no openxor files in $1"
		h="$(sha256_of "$f")"
		printf '%s  %s\n' "$h" "${f##*/}"
	done
}

cmd_build() {
	[ $# -eq 2 ] || usage
	local version="$1" dir="$2" toolchain have target goos goarch name
	[[ "$version" =~ $semver ]] || die "VERSION must look like 1.2.3 or 1.2.3-rc.1, with no v in front (got $version)"
	toolchain="$(go_version)"
	if [ -e "$dir" ] && [ -n "$(ls -A "$dir")" ]; then
		die "$dir already has files in it; give a new or empty folder"
	fi
	mkdir -p "$dir"

	# Pin everything that changes the output, whatever this computer's own Go settings are.
	# If this computer has a different Go version, Go downloads the exact one first.
	# GOENV=off ignores settings saved with "go env -w", and GOWORK=off ignores any go.work
	# file in a folder above this one, which would otherwise change the code that is built.
	# Go's experimental features (GOEXPERIMENT) and FIPS mode (GOFIPS140) stay at their defaults.
	unset GOEXPERIMENT GOFIPS140
	export GOTOOLCHAIN="$toolchain" GOENV=off GOWORK=off CGO_ENABLED=0 GOFLAGS=-mod=readonly GOAMD64=v1 GOARM64=v8.0
	have="$(go env GOVERSION)"
	[ "$have" = "$toolchain" ] || die "expected Go $toolchain, but Go reports $have"
	echo "building openxor $version with $toolchain, the Go version named in go.mod"

	for target in $targets; do
		goos="${target%/*}"
		goarch="${target#*/}"
		name="$(file_name "$version" "$goos" "$goarch")"
		GOOS="$goos" GOARCH="$goarch" go build -trimpath -buildvcs=false \
			-ldflags "-s -w -buildid= -X openxor.com/internal/cli.Version=$version" \
			-o "$dir/$name" ./cmd/openxor
		echo "built  $name"
	done

	sums_of "$dir" >"$dir/SHA256SUMS"
	echo
	echo "SHA-256 fingerprints, also saved in $dir/SHA256SUMS:"
	cat "$dir/SHA256SUMS"
}

cmd_compare() {
	[ $# -ge 2 ] || usage
	local first="$1" dir name files sum differ=0 n=0
	files="$(cd "$first" && ls -1)"
	[ -n "$files" ] || die "$first is empty"
	for dir in "$@"; do
		[ -d "$dir" ] || die "$dir is not a folder"
		if [ "$(cd "$dir" && ls -1)" != "$files" ]; then
			echo "DIFFERENT FILES: $first has"
			echo "$files" | sed 's/^/  /'
			echo "but $dir has"
			(cd "$dir" && ls -1) | sed 's/^/  /'
			exit 1
		fi
		# Each build's own SHA256SUMS must describe the files next to it.
		[ "$(sums_of "$dir")" = "$(cat "$dir/SHA256SUMS")" ] ||
			die "$dir/SHA256SUMS does not match the files in $dir"
	done

	echo "Comparing the files built on each machine:"
	for dir in "$@"; do echo "  $dir"; done
	echo
	for name in $files; do
		case "$name" in openxor-*) ;; *) continue ;; esac
		n=$((n + 1))
		sum="$(sha256_of "$first/$name")"
		for dir in "${@:2}"; do
			if ! cmp -s "$first/$name" "$dir/$name"; then
				echo "DIFFERENT  $name"
				echo "           $first: $sum"
				echo "           $dir: $(sha256_of "$dir/$name")"
				differ=1
				continue 2
			fi
		done
		echo "identical  $name  $sum"
	done
	echo
	if [ "$differ" -ne 0 ]; then
		echo "The builds are NOT identical, so this release can't be reproduced. Stopping."
		exit 1
	fi
	echo "All $n openxor files are byte-for-byte identical on all $# machines."
}

cmd_manifest() {
	[ $# -eq 5 ] || usage
	local dir="$1" version="$2" tag="$3" commit="$4" date="$5" toolchain target goos goarch name l size first=1
	[[ "$version" =~ $semver ]] || die "VERSION must look like 1.2.3 or 1.2.3-rc.1 (got $version)"
	[ "$tag" = "v$version" ] || die "TAG must be v$version (got $tag)"
	[[ "$commit" =~ ^[0-9a-f]{7,40}$ ]] || die "COMMIT must be a git commit ID (got $commit)"
	[[ "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "DATE must look like 2026-12-01 (got $date)"
	toolchain="$(go_version)"
	[ "$(sums_of "$dir")" = "$(cat "$dir/SHA256SUMS")" ] || die "$dir/SHA256SUMS does not match the files in $dir"

	# Every value is checked above or computed here, so none needs escaping.
	{
		printf '{\n'
		printf '  "version": "%s",\n' "$version"
		printf '  "tag": "%s",\n' "$tag"
		printf '  "commit": "%s",\n' "$commit"
		printf '  "built": "%s",\n' "$date"
		printf '  "go": "%s",\n' "$toolchain"
		printf '  "files": ['
		for target in $targets; do
			goos="${target%/*}"
			goarch="${target#*/}"
			name="$(file_name "$version" "$goos" "$goarch")"
			[ -f "$dir/$name" ] || die "$dir/$name is missing"
			l="$(labels "$goos" "$goarch")"
			size=$(($(wc -c <"$dir/$name")))
			[ "$first" -eq 1 ] || printf ','
			first=0
			printf '\n    { "os": "%s", "arch": "%s", "name": "%s", "size": %d, "sha256": "%s" }' \
				"${l%%|*}" "${l#*|}" "$name" "$size" "$(sha256_of "$dir/$name")"
		done
		printf '\n  ]\n}\n'
	} >"$dir/release.json"
	cat "$dir/release.json"
}

[ $# -ge 1 ] || usage
what="$1"
shift
case "$what" in
build) cmd_build "$@" ;;
compare) cmd_compare "$@" ;;
manifest) cmd_manifest "$@" ;;
go-version)
	[ $# -eq 0 ] || usage
	go_version
	;;
*) usage ;;
esac
