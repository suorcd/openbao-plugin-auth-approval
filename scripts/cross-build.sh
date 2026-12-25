#!/bin/sh
# Cross-build each GoReleaser target for all three binaries.
# The flake check phase runs the same loop in CI.
# Run it by hand before a release tag too.
set -eu
for os in linux darwin; do
	for arch in amd64 arm64; do
		for cmd in openbao-plugin-auth-approval bao-approval-helper bao-approval-mcp; do
			echo "build $os/$arch $cmd"
			CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
				go build -buildvcs=false -o /dev/null "./cmd/$cmd"
		done
	done
done
echo "all cross-build targets pass"
