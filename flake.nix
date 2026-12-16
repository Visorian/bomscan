{
  description = "Bomscan CLI for container images and Dockerfiles";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux"];
    forEachSystem = nixpkgs.lib.genAttrs systems;
  in {
    packages = forEachSystem (system: let
      pkgs = nixpkgs.legacyPackages.${system};
      bomscan-engine = pkgs.buildGoModule (finalAttrs: {
        pname = "bomscan-engine";
        version = "0.0.0-dev" + pkgs.lib.optionalString (self ? shortRev) "+${self.shortRev}";
        src = ./engine;
        vendorHash = "sha256-IojR1pV8j9M8DvjXNezNZDsuMoxSUqLSULXe5f0NV18=";
        subPackages = ["cmd/bomscan-engine"];
        env.CGO_ENABLED = 0;
        ldflags = ["-s" "-w" "-X main.version=${finalAttrs.version}"];
        # The CLI tests generate Bash scripts inside a sandbox without /usr/bin/env.
        preCheck = ''
          substituteInPlace cmd/bomscan-engine/*_test.go \
            --replace-quiet '#!/usr/bin/env bash' '#!${pkgs.runtimeShell}'
        '';
        meta = {
          mainProgram = finalAttrs.pname;
          license = pkgs.lib.licenses.asl20;
          platforms = systems;
        };
      });
    in {
      inherit bomscan-engine;
      default = bomscan-engine;
    });

    checks = forEachSystem (system: {
      version = nixpkgs.legacyPackages.${system}.testers.testVersion {
        package = self.packages.${system}.default;
        command = "bomscan-engine version";
      };
    });
  };
}
