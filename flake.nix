{
  description = "JioIDU: self-contained Go + Nix toolkit for JIDU6xxx QA, stock unlock, archival backup, UBI building, OpenWrt provisioning, and Dual-WAN CAKE profiles";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      version = "0.2.0";
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      runtimeToolsFor = pkgs: [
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
    in
    {
      packages = forAllSystems (pkgs:
        let
          runtimeTools = runtimeToolsFor pkgs;
          jioiduPkg = pkgs.buildGoModule {
            pname = "jioidu";
            inherit version;
            src = ./.;
            vendorHash = null;
            subPackages = [ "cmd/jioidu" ];
            ldflags = [ "-s" "-w" ];
            nativeBuildInputs = [ pkgs.makeWrapper ];
            nativeCheckInputs = [
              pkgs.openssh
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
          releasePkg = pkgs.buildGoModule {
            pname = "jioidu-release";
            inherit version;
            src = ./.;
            vendorHash = null;
            nativeBuildInputs = [ pkgs.coreutils pkgs.gnutar ];
            doCheck = false;
            buildPhase = ''
              runHook preBuild
              export GOCACHE="$TMPDIR/go-cache"
              mkdir -p "$TMPDIR/dist"
              for arch in amd64 arm64; do
                stage="$TMPDIR/dist/jioidu-${version}-linux-$arch"
                mkdir -p "$stage/profiles"
                CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$stage/jioidu" ./cmd/jioidu
                cp ${./sources.json} "$stage/sources.json"
                cp -r ${./profiles}/. "$stage/profiles/"
                cp ${./README.md} ${./LICENSE} ${./CREDITS.md} "$stage/"
                tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
                  -C "$TMPDIR/dist" -czf "$TMPDIR/dist/jioidu-${version}-linux-$arch.tar.gz" "jioidu-${version}-linux-$arch"
              done
              runHook postBuild
            '';
            installPhase = ''
              mkdir -p "$out"
              cp "$TMPDIR/dist"/*.tar.gz "$out/"
              (cd "$out" && sha256sum *.tar.gz > SHA256SUMS)
            '';
          };
        in
        {
          default = jioiduPkg;
          jioidu = jioiduPkg;
          release = releasePkg;
        }
      );

      checks = forAllSystems (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = (runtimeToolsFor pkgs) ++ [
            pkgs.go
            pkgs.gopls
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
