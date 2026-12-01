{
  description = "RADIUS client with JSON metrics output, for use as a monitoring probe";

  inputs = {
    # go.mod requires go 1.26, which is new enough that only unstable has it.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f {
            inherit system;
            pkgs = nixpkgs.legacyPackages.${system};
          }
        );

      # Mirrors what the Makefile stamps via git describe, so that
      # probe.version in the JSON output identifies the build instead of
      # reporting "(devel)".
      version = self.shortRev or self.dirtyShortRev or "dirty";

      # The push-to-Zabbix wrappers in contrib/zabbix, packaged with their
      # runtime dependencies on PATH, so they run the same under nix run,
      # cron or a systemd timer.
      zabbixScripts = [
        "radius-eaptls-zabbix"
        "radius-mschapv2-zabbix"
      ];

      mkZabbixScript =
        pkgs: radius-client: name:
        pkgs.runCommand name
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
            meta = {
              description = "Run a radius-client probe and push the result to Zabbix";
              mainProgram = name;
              license = nixpkgs.lib.licenses.mit;
              inherit (nixpkgs.lib.platforms) unix;
            };
          }
          ''
            install -Dm755 ${./contrib/zabbix/${name}.sh} "$out/libexec/${name}.sh"
            patchShebangs "$out/libexec"
            makeWrapper "$out/libexec/${name}.sh" "$out/bin/${name}" \
              --prefix PATH : ${
                pkgs.lib.makeBinPath [
                  radius-client
                  pkgs.jq
                  pkgs.coreutils
                  pkgs.gnused
                  # 7.0 to match the version the templates are exported for.
                  pkgs.zabbix70.agent
                ]
              }
          '';
    in
    {
      packages = forAllSystems (
        { pkgs, ... }:
        rec {
          default = radius-client;

          radius-eaptls-zabbix = mkZabbixScript pkgs radius-client "radius-eaptls-zabbix";
          radius-mschapv2-zabbix = mkZabbixScript pkgs radius-client "radius-mschapv2-zabbix";

          # For enrolling the EAP-TLS probe's client certificate.
          scepclient = import ./nix/scepclient.nix { inherit pkgs; };

          radius-client = pkgs.buildGoModule {
            pname = "radius-client";
            inherit version;
            src = self;

            # Hash of the Go module dependencies. It goes stale whenever go.mod
            # changes, and the build then fails with a hash mismatch. To
            # regenerate: set this to lib.fakeHash, run nix build, and copy the
            # hash the error reports as "got".
            vendorHash = "sha256-rhfKDYjFNrHzh0scuzfRZh2MUEoAUmSWu3qYoPKakYo=";

            # The module is named go-radclient, so the toolchain names the
            # binary after it. Every doc and example calls the command
            # radius-client, so keep that name.
            postInstall = ''
              mv "$out/bin/go-radclient" "$out/bin/radius-client"
            '';

            ldflags = [
              "-s"
              "-w"
              "-X github.com/nnnc-org/go-radclient/cmd.version=${version}"
            ];

            # buildGoModule runs go test ./... in checkPhase. The suite binds
            # listeners on loopback, which the build sandbox permits.
            doCheck = true;

            meta = {
              description = "RADIUS client with JSON metrics output for monitoring probes";
              homepage = "https://github.com/nnnc-org/go-radclient";
              license = nixpkgs.lib.licenses.mit;
              mainProgram = "radius-client";
              inherit (nixpkgs.lib.platforms) unix;
            };
          };
        }
      );

      apps = forAllSystems (
        { system, ... }:
        rec {
          default = radius-client;
          radius-client = {
            type = "app";
            program = "${self.packages.${system}.radius-client}/bin/radius-client";
            meta.description = "Run the RADIUS client";
          };
        }
        // {
          scepclient = {
            type = "app";
            program = nixpkgs.lib.getExe self.packages.${system}.scepclient;
            meta.description = "Enroll a certificate over SCEP";
          };
        }
        // nixpkgs.lib.genAttrs zabbixScripts (name: {
          type = "app";
          program = nixpkgs.lib.getExe self.packages.${system}.${name};
          meta.description = "Run a radius-client probe and push the result to Zabbix";
        })
      );

      devShells = forAllSystems (
        { pkgs, system }:
        {
          default = pkgs.mkShell {
            packages = [
              # radius-client itself, built from the checkout, so it is on
              # PATH as soon as the shell opens. The test suite is skipped
              # here: a failing test you are in the middle of fixing should
              # not stop the shell from opening. `nix flake check` and
              # `nix build` still run it.
              (self.packages.${system}.radius-client.overrideAttrs { doCheck = false; })
              pkgs.go
              pkgs.gopls
              pkgs.gotools
              # CI gates on this, so having it here beats discovering a lint
              # failure after pushing.
              pkgs.golangci-lint
              pkgs.gnumake
              # go test -race needs cgo, which needs a C compiler.
              pkgs.gcc
              # For reading the --json output and for generating test
              # certificates by hand.
              pkgs.jq
              pkgs.openssl
              # zabbix_sender, for contrib/zabbix/radius-eaptls-zabbix.sh.
              # 7.0 to match the version the template is exported for.
              pkgs.zabbix70.agent
              # For enrolling the EAP-TLS probe certificate over SCEP.
              self.packages.${system}.scepclient
            ];

            shellHook = ''
              echo "go-radclient dev shell -- $(go version)"
              echo "  radius-client on PATH, built from this checkout when the shell opened"
              echo "  make          build ./bin/radius-client"
              echo "  make test     go test -race ./..."
              echo "  make checks   fmt, vet, tidy, lint, test"
            '';
          };
        }
      );

      # nix flake check builds the package, which runs the test suite.
      checks = forAllSystems (
        { system, ... }:
        {
          radius-client = self.packages.${system}.radius-client;
        }
      );

      formatter = forAllSystems ({ pkgs, ... }: pkgs.nixfmt-tree);
    };
}
