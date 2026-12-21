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
      in
      {
        packages = rec {
          default = openbao-plugin-auth-approval;

          openbao-plugin-auth-approval =
            let
              version = "0.1.0";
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

              # PLACEHOLDER: this flake was authored in an
              # environment without Nix, so vendorHash has not
              # been pinned yet. First `nix build` on a machine
              # with Nix will fail and print the real hash;
              # paste it here. Do not tag a release until this
              # is a real sha256-... value.
              vendorHash = "sha256-PQi7jkgvfQO2+ARgQG7iMYRARnkDAJBmG7wJtRCEwVo=";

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
    );
}
