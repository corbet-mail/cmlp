{
  description = "cmlp: the mail plan tool. Normalizes, diffs and renders Stalwart idempotent plans. Consumed by the deployer (nixmail).";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAll = f: lib.genAttrs systems (s: f s nixpkgs.legacyPackages.${s});

      # Only the program sources: docs and CI edits do not rebuild the package.
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./src
          ./tests
          ./examples
          ./tools
        ];
      };

      package =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          # the shipped Python tools need their interpreter fixed by patchShebangs, which looks it up among the runtime inputs (an image has no /usr/bin/env)
          buildInputs = [ pkgs.python3 ];
          pname = "cmlp";
          version = (lib.importTOML ./Cargo.toml).package.version;
          inherit src;
          cargoLock.lockFile = ./Cargo.lock;
          # The unit and end-to-end tests run in the build sandbox.
          doCheck = true;
          # The drift report wrapper (snapshot + diff), run by a scheduled job next to stalwart-cli.
          postInstall = ''
            install -Dm755 tools/cmlp-drift $out/bin/cmlp-drift
            install -Dm755 tools/cmlp-http-apply $out/bin/cmlp-http-apply
            patchShebangs $out/bin/cmlp-drift $out/bin/cmlp-http-apply
          '';
          meta = {
            description = "Mail plan tool: normalize, diff and render Stalwart idempotent plans";
            license = lib.licenses.lgpl3Plus;
            mainProgram = "cmlp";
          };
        };
    in
    {
      packages = forAll (
        _: pkgs: {
          default = package pkgs;
          cmlp = package pkgs;
        }
      );

      checks = forAll (
        _: pkgs: {
          cmlp = package pkgs;
          # Offline test of the drift script with stub programs.
          drift-script =
            pkgs.runCommand "cmlp-test-drift-script" { nativeBuildInputs = [ pkgs.bash pkgs.gnused pkgs.coreutils ]; }
              ''
                bash ${./tests/drift.sh} ${./tools/cmlp-drift}
                touch $out
              '';
          # Offline test of the HTTP settings applier against a stub of Stalwart's answers.
          http-apply =
            pkgs.runCommand "cmlp-test-http-apply" { nativeBuildInputs = [ pkgs.python3 ]; }
              ''
                cp -r ${./tools} ./tools
                cp -r ${./tests} ./tests
                chmod -R u+w .
                export HOME=$PWD
                python3 -I tests/http-apply.test.py > $out
              '';
        }
      );

      devShells = forAll (
        _: pkgs: {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              clippy
              rustc
              rustfmt
            ];
          };
        }
      );
    };
}
