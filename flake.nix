{
  description = "Read-only operational and policy monitoring for AdGuard Home";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixpkgs-unstable/nixexprs.tar.zst";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      crane,
      ...
    }:
    let
      supportedSystems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      perSystem =
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
          inherit (pkgs) lib;
          rustToolchainFor = p: p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchainFor;

          # Only inputs to the build and its tests, so documentation changes
          # reuse earlier results.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              (craneLib.fileset.commonCargoSources ./.)
              ./deploy
              ./schemas
              ./testdata/api
            ];
          };
          commonArgs = {
            inherit src;
            pname = "adguard-sentinel";
            inherit ((lib.importTOML ./Cargo.toml).workspace.package) version;
            strictDeps = true;
          };
          # Dependencies build separately so their store paths change only
          # with the lockfiles and can be restored from the CI cache.
          releaseDependencies = craneLib.buildDepsOnly (commonArgs // { doCheck = false; });
          devArgs = commonArgs // {
            CARGO_PROFILE = "dev";
            cargoExtraArgs = "--locked --all-features";
          };
          devDependencies = craneLib.buildDepsOnly devArgs;

          package = craneLib.buildPackage (
            commonArgs
            // {
              cargoArtifacts = releaseDependencies;
              # Tests run in the dev profile as the `tests` check.
              doCheck = false;
              # Embed the dependency list for `cargo audit bin`, as nixpkgs'
              # Rust builder does.
              nativeBuildInputs = [ pkgs.cargo-auditable ];
              cargoBuildCommand = "cargo auditable build --profile release";
              postInstall = ''
                install -Dm644 deploy/systemd/adguard-sentinel.service \
                  $out/share/adguard-sentinel/systemd/adguard-sentinel.service
                install -Dm644 deploy/systemd/adguard-sentinel.timer \
                  $out/share/adguard-sentinel/systemd/adguard-sentinel.timer
              '';
              meta = {
                description = "Read-only operational and policy monitoring for AdGuard Home";
                license = with lib.licenses; [
                  asl20
                  mit
                ];
                mainProgram = "adguard-sentinel";
                platforms = supportedSystems;
              };
            }
          );
        in
        {
          inherit package;

          # The commit-only checks of `just gate`, except the documentation
          # check, which needs a Git checkout.
          checks = {
            inherit package;
            tests = craneLib.cargoTest (
              devArgs
              // {
                cargoArtifacts = devDependencies;
                cargoTestExtraArgs = "--workspace";
              }
            );
            clippy = craneLib.cargoClippy (
              devArgs
              // {
                cargoArtifacts = devDependencies;
                cargoClippyExtraArgs = "--workspace --all-targets -- -D warnings";
              }
            );
            rustfmt = craneLib.cargoFmt (commonArgs // { cargoExtraArgs = "--all"; });
            nixfmt = pkgs.runCommand "nixfmt-check" { nativeBuildInputs = [ pkgs.nixfmt ]; } ''
              nixfmt --check ${./flake.nix}
              touch $out
            '';
            dependency-policy = craneLib.cargoDeny (
              commonArgs
              // {
                cargoDenyChecks = "bans licenses sources";
              }
            );
            schemas =
              let
                schemaSource = lib.fileset.toSource {
                  root = ./.;
                  fileset = lib.fileset.unions [
                    ./schemas
                    ./tools/check-schemas.sh
                  ];
                };
              in
              pkgs.runCommand "schema-check" { } ''
                bash ${schemaSource}/tools/check-schemas.sh ${lib.getExe package}
                touch $out
              '';
          };

          devShell = pkgs.mkShell {
            packages = [
              pkgs.cargo-deny
              pkgs.just
              pkgs.nixfmt
              pkgs.python3
              (rustToolchainFor pkgs)
            ];
          };

          formatter = pkgs.nixfmt;
        };
      bySystem = forAllSystems perSystem;
    in
    {
      packages = builtins.mapAttrs (_: outputs: { default = outputs.package; }) bySystem;
      checks = builtins.mapAttrs (_: outputs: outputs.checks) bySystem;
      devShells = builtins.mapAttrs (_: outputs: { default = outputs.devShell; }) bySystem;
      formatter = builtins.mapAttrs (_: outputs: outputs.formatter) bySystem;
    };
}
