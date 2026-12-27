{
  description = "rootgate — stylizable Windows-UAC-style Polkit & sudo elevation agent for Linux/Wayland (Pure Blood v0.0.25)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});

      bloodVersion = "0.0.25";
      bloodPins = {
        x86_64-linux = {
          host = "linux-x86_64";
          sha256 = "0c5e90877eda2a174500dbe02f37b35b0c5e771a7e60919b3eb42cb517fd7e84";
          ldName = "ld-linux-x86-64.so.2";
        };
        aarch64-linux = {
          host = "linux-arm64";
          sha256 = "68a0dd09f4386ee8a39c4120857e015fc94afa1830ca98341bb7a0fb294b2249";
          ldName = "ld-linux-aarch64.so.1";
        };
      };
    in
    {
      packages = forAllSystems (system: pkgs:
        let
          pin = bloodPins.${system};
          bloodTarball = pkgs.fetchurl {
            url = "https://github.com/anomalyco/blood/releases/download/v${bloodVersion}/blood-${bloodVersion}-${pin.host}.tar.gz";
            sha256 = pin.sha256;
          };

          rootgate = pkgs.stdenv.mkDerivation {
            pname = "rootgate";
            version = "0.2.0";
            src = self;

            nativeBuildInputs = with pkgs; [
              llvmPackages_21.clangUseLLVM
              llvmPackages_21.lld
              makeWrapper
              patchelf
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

            # Wrap $out/libexec/rootgate-agent -> $out/bin/rootgate-agent in postFixup so
            # pam_rootgate pins the exact immutable ELF binary in /proc/<pid>/exe.
            dontWrapGApps = true;
            dontConfigure = true;

            buildPhase = ''
              runHook preBuild

              export HOME="$TMPDIR/home"
              mkdir -p "$HOME" "$TMPDIR/blood-toolchain" "$TMPDIR/blood-cache" build

              # Unpack Blood 0.0.25 preserving std-store mtimes; patchelf --set-interpreter
              # keeps ELF NT_GNU_BUILD_ID intact so std-store verification passes in the pure Nix sandbox.
              tar -xzf "${bloodTarball}" -C "$TMPDIR/blood-toolchain"
              chmod u+w "$TMPDIR/blood-toolchain/blood"
              patchelf --set-interpreter "${pkgs.glibc}/lib/${pin.ldName}" "$TMPDIR/blood-toolchain/blood"

              export BLOOD_TOOLCHAIN=local
              export BLOOD_CC="${pkgs.llvmPackages_21.clangUseLLVM}/bin/clang"
              export BLOOD_STD_STORE="$TMPDIR/blood-toolchain/std-store"
              export BLOOD_CACHE_DIR="$TMPDIR/blood-cache"
              export NIX_LDFLAGS="-rpath ${pkgs.lib.makeLibraryPath (with pkgs; [ gtk4 gtk4-layer-shell glib linux-pam ])} ''${NIX_LDFLAGS:-}"

              "$TMPDIR/blood-toolchain/blood" check
              "$TMPDIR/blood-toolchain/blood" lint
              "$TMPDIR/blood-toolchain/blood" build pam_rootgate --release --emit cdylib --rt-prefix rgpam -o build/pam_rootgate.so
              "$TMPDIR/blood-toolchain/blood" build agent.main --release -o build/rootgate-agent

              runHook postBuild
            '';

            doCheck = true;
            checkPhase = ''
              runHook preCheck
              export NIX_LDFLAGS="-rpath ${pkgs.lib.makeLibraryPath (with pkgs; [ gtk4 gtk4-layer-shell glib linux-pam ])} ''${NIX_LDFLAGS:-}"
              "$TMPDIR/blood-toolchain/blood" test --guard
              runHook postCheck
            '';

            installPhase = ''
              runHook preInstall

              mkdir -p "$out/bin" "$out/libexec" "$out/lib/security" \
                "$out/share/rootgate/themes" "$out/lib/systemd/user" "$out/lib/systemd/user-preset"

              install -Dm755 build/rootgate-agent "$out/libexec/rootgate-agent"
              install -Dm755 build/pam_rootgate.so "$out/lib/security/pam_rootgate.so"
              install -Dm755 dist/rootgate-setup "$out/bin/rootgate-setup"
              install -Dm644 themes/default.css "$out/share/rootgate/themes/default.css"
              install -Dm644 dist/10-rootgate.sudoers "$out/share/rootgate/10-rootgate.sudoers"
              install -Dm644 dist/rootgate-agent.service "$out/lib/systemd/user/rootgate-agent.service"
              install -Dm644 dist/90-rootgate.preset "$out/lib/systemd/user-preset/90-rootgate.preset"

              runHook postInstall
            '';

            postFixup = ''
              makeWrapper "$out/libexec/rootgate-agent" "$out/bin/rootgate-agent" \
                "''${gappsWrapperArgs[@]}"
            '';

            meta = with pkgs.lib; {
              description = "Stylizable Windows-UAC-style Polkit & sudo elevation agent for Linux/Wayland";
              homepage = "https://github.com/cinderflaer/rootgate";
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

      devShells = forAllSystems (system: pkgs:
        let
          pin = bloodPins.${system};
          bloodTarball = pkgs.fetchurl {
            url = "https://github.com/anomalyco/blood/releases/download/v${bloodVersion}/blood-${bloodVersion}-${pin.host}.tar.gz";
            sha256 = pin.sha256;
          };
        in
        {
          default = pkgs.mkShell {
            nativeBuildInputs = with pkgs; [
              llvmPackages_21.clangUseLLVM
              llvmPackages_21.lld
              binutils
              patchelf
              pkg-config
              python3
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

            BLOOD_TOOLCHAIN = "local";
            BLOOD_CC = "${pkgs.llvmPackages_21.clangUseLLVM}/bin/clang";

            shellHook = ''
              _rg_blood_dir="''${XDG_CACHE_HOME:-$HOME/.cache}/blood/toolchain-${bloodVersion}"
              if [ ! -x "$_rg_blood_dir/blood" ] || [ ! -s "$_rg_blood_dir/std-store/sysroot.k2" ]; then
                mkdir -p "$(dirname "$_rg_blood_dir")"
                _rg_tmp="$(mktemp -d "$(dirname "$_rg_blood_dir")/.toolchain-${bloodVersion}.XXXXXX")"
                if tar -xzf "${bloodTarball}" -C "$_rg_tmp" && [ -s "$_rg_tmp/std-store/sysroot.k2" ]; then
                  chmod u+w "$_rg_tmp/blood"
                  patchelf --set-interpreter "${pkgs.glibc}/lib/${pin.ldName}" "$_rg_tmp/blood"
                  rm -rf "$_rg_blood_dir"
                  mv "$_rg_tmp" "$_rg_blood_dir"
                else
                  rm -rf "$_rg_tmp"
                fi
                unset _rg_tmp
              fi
              export PATH="$_rg_blood_dir:$PATH"
              export BLOOD_STD_STORE="$_rg_blood_dir/std-store"
              unset _rg_blood_dir
            '';
          };
        });
    };
}
