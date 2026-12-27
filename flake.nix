{
  description = "JioIDU: self-contained Go + Nix toolkit for JIDU6xxx QA, stock unlock, archival backup, UBI building, OpenWrt provisioning, and Dual-WAN CAKE profiles";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs:
        let
          runtimeTools = [
            pkgs.openssh
            pkgs.openssl
            pkgs.mtdutils
            pkgs.zstd
            pkgs.gnutar
            pkgs.ethtool
            pkgs.iproute2
            pkgs.iputils
            pkgs.networkmanager
            pkgs.iwd
            pkgs.curl
          ];
          jioiduPkg = pkgs.buildGoModule {
            pname = "jioidu";
            version = "0.2.0";
            src = ./.;
            vendorHash = null;
            subPackages = [ "cmd/jioidu" ];
            nativeBuildInputs = [ pkgs.makeWrapper ];
            nativeCheckInputs = [
              pkgs.openssl
              pkgs.mtdutils
              pkgs.zstd
            ];
            checkPhase = ''
              runHook preCheck
              export JIOIDU_SOURCES="$PWD/sources.json"
              export JIOIDU_PROFILES_DIR="$PWD/profiles"
              go test -v -race ./...
              runHook postCheck
            '';
            postInstall = ''
              mkdir -p $out/share/jioidu
              cp ${./sources.json} $out/share/jioidu/sources.json
              cp -r ${./profiles} $out/share/jioidu/profiles
              wrapProgram $out/bin/jioidu \
                --prefix PATH : ${pkgs.lib.makeBinPath runtimeTools} \
                --set-default JIOIDU_SOURCES $out/share/jioidu/sources.json \
                --set-default JIOIDU_PROFILES_DIR $out/share/jioidu/profiles
            '';
            meta = {
              description = "Declarative JIDU6xxx QA, stock unlock, backup, UBI, OpenWrt flash & audit CLI";
              mainProgram = "jioidu";
            };
          };
        in
        {
          default = jioiduPkg;
          jioidu = jioiduPkg;
        }
      );

      checks = forAllSystems (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            self.packages.${pkgs.stdenv.hostPlatform.system}.default
            pkgs.go
            pkgs.gopls
            pkgs.openssh
            pkgs.openssl
            pkgs.mtdutils
            pkgs.zstd
            pkgs.gnutar
            pkgs.ethtool
            pkgs.iproute2
            pkgs.iputils
            pkgs.networkmanager
            pkgs.iwd
            pkgs.curl
            pkgs.git
            pkgs.fish
          ];
          shellHook = ''
            export JIOIDU_SOURCES="$PWD/sources.json"
            export JIOIDU_PROFILES_DIR="$PWD/profiles"
          '';
        };
      });
    };
}
