{
  description = "rootgate — stylizable Windows-UAC-style Polkit elevation agent for Linux/Wayland";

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
          rootgate = pkgs.rustPlatform.buildRustPackage {
            pname = "rootgate";
            version = "0.1.0";
            src = self;

            cargoLock.lockFile = ./Cargo.lock;

            nativeBuildInputs = with pkgs; [
              makeWrapper
              pkg-config
              wrapGAppsHook4
            ];

            buildInputs = with pkgs; [
              dbus
              glib
              gtk4
              gtk4-layer-shell
              linux-pam
              polkit
              wayland
              wayland-protocols
            ];

            # Explicitly wrap $out/libexec/rootgate-agent -> $out/bin/rootgate-agent in postFixup
            # (after gappsWrapperArgsHook populates gappsWrapperArgs in preFixupPhases) so
            # pam_rootgate can pin the exact immutable ELF binary path in /proc/<pid>/exe.
            dontWrapGApps = true;

            postInstall = ''
              mkdir -p "$out/libexec" "$out/lib/security" "$out/share/rootgate/themes"

              mv "$out/bin/rootgate-agent" "$out/libexec/rootgate-agent"

              if [ -f "$out/lib/libpam_rootgate.so" ]; then
                install -Dm755 "$out/lib/libpam_rootgate.so" "$out/lib/security/pam_rootgate.so"
                rm -f "$out/lib/libpam_rootgate.so"
              else
                so_path=$(find target -maxdepth 3 -name libpam_rootgate.so | head -n 1)
                install -Dm755 "$so_path" "$out/lib/security/pam_rootgate.so"
              fi

              install -Dm644 themes/default.css "$out/share/rootgate/themes/default.css"
            '';

            postFixup = ''
              makeWrapper "$out/libexec/rootgate-agent" "$out/bin/rootgate-agent" \
                "''${gappsWrapperArgs[@]}"
            '';

            meta = with pkgs.lib; {
              description = "Stylizable Windows-UAC-style Polkit elevation agent for Linux/Wayland";
              license = licenses.mit;
              platforms = platforms.linux;
              mainProgram = "rootgate-agent";
            };
          };
        in
        {
          default = rootgate;
          inherit rootgate;
        });

      nixosModules = {
        default = import ./nix/module.nix self;
        rootgate = import ./nix/module.nix self;
      };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          nativeBuildInputs = with pkgs; [
            cargo
            clippy
            pkg-config
            rust-analyzer
            rustc
            rustfmt
          ];

          buildInputs = with pkgs; [
            dbus
            glib
            gtk4
            gtk4-layer-shell
            linux-pam
            polkit
            wayland
            wayland-protocols
          ];

          RUST_SRC_PATH = "${pkgs.rust.packages.stable.rustPlatform.rustLibSrc}";
        };
      });
    };
}
