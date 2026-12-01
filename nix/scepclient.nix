# scepclient from micromdm/scep, for enrolling the EAP-TLS probe's client
# certificate over SCEP. Copied from workstations-nixos (modules/scep/scep.nix).
{ pkgs }:

pkgs.buildGoModule rec {
  pname = "scepclient";
  version = "2.3.0";

  src = pkgs.fetchFromGitHub {
    owner = "micromdm";
    repo = "scep";
    rev = "v${version}";
    hash = "sha256-guATCYcTgiedZxBpp3ye7OvgjJV6Qe+dQujuvrwAnKs=";
  };

  subPackages = [ "cmd/scepclient" ];

  vendorHash = "sha256-ZqewHnNolp89epb2a31ZJGx1Nazx4tGg+cS1Yamut8E=";

  ldflags = [
    "-X main.version=${version}"
  ];

  meta = {
    description = "SCEP (Simple Certificate Enrollment Protocol) client";
    homepage = "https://github.com/micromdm/scep";
    license = pkgs.lib.licenses.mit;
    platforms = pkgs.lib.platforms.unix;
    mainProgram = "scepclient";
  };
}
