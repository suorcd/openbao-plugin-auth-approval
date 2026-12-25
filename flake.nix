{
  description = "OpenBao Auth Plugin for Human-in-the-Loop Approval";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        vendorHash = "sha256-ICH+EeiwyK8RjUN0LYqd/650JzCuTn/4tosh78BZBhM=";
      in
      {
        packages = rec {
          # The default output holds both binaries.
          # CI builds it, so the helper cannot rot.
          default = pkgs.symlinkJoin {
            name = "openbao-plugin-auth-approval-0.0.1-alpha.0";
            paths = [
              openbao-plugin-auth-approval
              bao-approval-helper
              bao-approval-mcp
            ];
          };

          bao-approval-helper = pkgs.buildGo127Module {
            pname = "bao-approval-helper";
            version = "0.0.1-alpha.0";
            src = ./.;
            subPackages = [ "cmd/bao-approval-helper" ];
            inherit vendorHash;
            # The plugin check phase runs the full suite,
            # helper tests included, with a real ntfy.
            doCheck = false;
            meta = with pkgs.lib; {
              description = "Client helpers for human-approved OpenBao tokens";
              homepage = "https://github.com/suorcd/openbao-plugin-auth-approval";
              license = licenses.mit;
              maintainers = [ ];
            };
          };

          bao-approval-mcp = pkgs.buildGo127Module {
            pname = "bao-approval-mcp";
            version = "0.0.1-alpha.0";
            src = ./.;
            subPackages = [ "cmd/bao-approval-mcp" ];
            inherit vendorHash;
            doCheck = false;
            meta = with pkgs.lib; {
              description = "MCP proxy for human-approved OpenBao tokens";
              homepage = "https://github.com/suorcd/openbao-plugin-auth-approval";
              license = licenses.mit;
              maintainers = [ ];
            };
          };

          # OCI image for k3s. Build with:
          # nix build .#bao-approval-mcp-image
          # Load with: docker load < result
          bao-approval-mcp-image = pkgs.dockerTools.buildLayeredImage {
            name = "bao-approval-mcp";
            tag = "0.0.1-alpha.0";
            contents = [ bao-approval-mcp pkgs.cacert ];
            config = {
              Entrypoint = [ "/bin/bao-approval-mcp" ];
              ExposedPorts = { "8471/tcp" = { }; };
              User = "65534:65534";
            };
          };

          openbao-plugin-auth-approval =
            let
              version = "0.0.1-alpha.0";
            in
            pkgs.buildGo127Module {
              pname = "openbao-plugin-auth-approval";
              inherit version;

              src = ./.;

              subPackages = [ "cmd/openbao-plugin-auth-approval" ];

              # Stamp the binary version so the nix-built artifact
              # self-identifies. RunningVersion must be a
              # v-prefixed semver for versioned plugin
              # registration, hence v${version} here.
              ldflags = [
                "-s"
                "-w"
                "-X main.version=v${version}"
              ];

              inherit vendorHash;

              # The check phase runs the full test suite and
              # one real ntfy integration test. It starts the
              # ntfy server from nixpkgs on localhost. The
              # topic needs a token. Wrong tokens must fail.
              nativeCheckInputs = [
                pkgs.ntfy-sh
                pkgs.curl
              ];

              checkPhase = ''
                runHook preCheck
                export HOME="$TMPDIR"
                ntfyDir="$(mktemp -d)"
                port=$((20000 + RANDOM % 20000))
                cat > "$ntfyDir/server.yml" <<EOF
                base-url: "http://127.0.0.1:$port"
                listen-http: "127.0.0.1:$port"
                cache-file: "$ntfyDir/cache.db"
                auth-file: "$ntfyDir/user.db"
                auth-default-access: "deny-all"
                enable-signup: false
                EOF
                export NTFY_CONFIG_FILE="$ntfyDir/server.yml"
                # The auth file must exist before user commands.
                # Start the server one time to create it.
                ntfy serve --config="$NTFY_CONFIG_FILE" \
                  > "$ntfyDir/server-first.log" 2>&1 &
                firstPid=$!
                for i in $(seq 1 50); do
                  if curl -fs "http://127.0.0.1:$port/v1/health" > /dev/null; then
                    break
                  fi
                  sleep 0.2
                done
                kill $firstPid
                wait $firstPid 2>/dev/null || true
                NTFY_PASSWORD="integration-test-password" \
                  ntfy user add --role=admin testuser
                token="$(ntfy token add testuser | grep -o 'tk_[A-Za-z0-9]*' | head -n 1)"
                if [ -z "$token" ]; then
                  echo "ntfy token creation failed"
                  exit 1
                fi
                ntfy serve --config="$NTFY_CONFIG_FILE" \
                  > "$ntfyDir/server.log" 2>&1 &
                ntfyPid=$!
                trap 'kill $ntfyPid 2>/dev/null || true' EXIT
                for i in $(seq 1 50); do
                  if curl -fs "http://127.0.0.1:$port/v1/health" > /dev/null; then
                    break
                  fi
                  sleep 0.2
                done
                curl -fs "http://127.0.0.1:$port/v1/health" > /dev/null || {
                  cat "$ntfyDir/server.log"
                  exit 1
                }
                export NTFY_TEST_URL="http://127.0.0.1:$port"
                export NTFY_TEST_TOKEN="$token"
                export NTFY_TEST_TOPIC="approval-integration"
                go test -count=1 ./...
                # Cross-build each GoReleaser target.
                # The helper priv path is Linux only.
                # Darwin must still build clean.
                for os in linux darwin; do
                  for arch in amd64 arm64; do
                    for cmd in openbao-plugin-auth-approval bao-approval-helper bao-approval-mcp; do
                      echo "cross-build $os/$arch $cmd"
                      CGO_ENABLED=0 GOOS=$os GOARCH=$arch \
                        go build -buildvcs=false -o /dev/null ./cmd/$cmd
                    done
                  done
                done
                kill $ntfyPid
                trap - EXIT
                runHook postCheck
              '';

              meta = with pkgs.lib; {
                description = "OpenBao auth plugin for human-in-the-loop approval of agent logins";
                homepage = "https://github.com/suorcd/openbao-plugin-auth-approval";
                license = licenses.mit;
                maintainers = [ ];
              };
            };
        };

        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            go_1_27
            goreleaser
            gnumake
            gotools
            golangci-lint
          ];

          shellHook = ''
            echo "OpenBao Approval Plugin Dev Environment loaded."
            echo "Go version: $(go version)"
          '';
        };
      }
    )
    // {
      nixosModules.default =
        { pkgs, lib, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.bao-approval-helper.package =
            lib.mkDefault self.packages.${pkgs.system}.bao-approval-helper;
        };
    };
}
