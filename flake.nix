{
  description = "rootgate (Blood v0.0.24) — stylizable Windows-UAC-style Polkit & sudo elevation agent for Linux/Wayland";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      nixosModules = {
        default = import ./nix/module.nix self;
        rootgate = import ./nix/module.nix self;
      };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          nativeBuildInputs = with pkgs; [
            llvmPackages_21.clangUseLLVM
            llvmPackages_21.lld
            binutils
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

          BLOOD_CC = "${pkgs.llvmPackages_21.clangUseLLVM}/bin/clang";

          shellHook = ''
            if [ -x "$HOME/.blood/toolchains/v0.0.24/blood" ]; then
              export PATH="$HOME/.blood/toolchains/v0.0.24:$PATH"
            fi
          '';
        };
      });
    };
}
