# rootgate

A stylizable, Windows-UAC-style system-wide Polkit and `sudo` elevation agent for Linux/Wayland — written in **Blood `v0.0.24`**.

Instead of typing a root/sudo password on every elevation, `rootgate` intercepts system Polkit requests (`pkexec`, `gparted`, `virt-manager`, `systemctl`, or any custom app wrapped with `pkexec`) and `sudo` requests, presenting a full-screen dimmed Wayland overlay (`wlr-layer-shell` + GTK4 CSS) with **Allow / Deny** consent.

## Architecture

- **`core/`** — 100% Pure Blood (`caps: []`, zero FFI, zero unsafe):
  - `pam_verify.blood`: PAM option parser (`PamConfig`), constant-time equality, hex encoding, `/proc/<pid>/environ` sanitizer, `/proc/<pid>/status` UID/tracer checks, systemd cgroup & logind session verification (`TYPE=wayland|x11`, `CLASS=manager`, `DISPLAY=`), `argv[0]`-spoof-resistant cmdline formatting, and binary ownership/mode checks.
  - `helper_proto.blood` & `pam_sock_proto.blood`: Polkit agent-helper line parser, `\xHH`/`\\`/`\n`/`\t` unescaper, 16–128 char lowercase hex nonce validator, and `ROOTGATE_PAM_V1` Unix socket protocol parser.
  - `dbus_wire.blood`: Pure Blood D-Bus v1 binary wire encoder/decoder + SASL `EXTERNAL` framing (`Hello`, `login1.Manager.GetUser`, `Properties.Get("Display")`, `RegisterAuthenticationAgent`, `UnregisterAuthenticationAgent`, `BeginAuthentication`, `CancelAuthentication`, `Ping`, `Introspect`).
  - `prompt_state.blood`: Elevation scheduler supporting FIFO queueing (cap 16), live stacking of concurrent same-service/user `sudo` prompts onto one card (`Allow All (N)`), and the 1500ms post-Allow burst grace window.
  - `cli.blood` & `default_theme.blood`: CLI parser (`--theme`, `--guard-ms`, `--demo`, `--demo-password`, `-V`, `-h`) and bundled `themes/default.css`.
- **`pam_rootgate/`** — Minimal PAM module (`pam_rootgate.so`, ~237 KiB, Blood `--emit cdylib`) installed ahead of `pam_unix.so` in `/etc/pam.d/polkit-1` (`sufficient`, `mode=conv`) and `/etc/pam.d/sudo` (`[success=done maxtries=die default=ignore]`, `mode=socket`). Verifies:
  1. Allowed PAM service (`polkit-1` / `sudo`).
  2. Kernel-authenticated peer process (`SO_PEERCRED` on the Polkit/`pam.sock` FD, or `getppid()` on legacy pipes) pinned via an `O_DIRECTORY` `/proc/<pid>` fd to prevent PID-reuse TOCTOU.
  3. Exact inode + canonical path match against a root-owned, non-writable `agent_exe` binary, plus systemd unit cgroup pinning (`cgroup_suffix=/rootgate-agent.service`).
  4. Process integrity before and after the challenge (`TracerPid == 0`, UID match, strict environment checks blocking `LD_PRELOAD`/`LD_AUDIT`/`DBUS_SYSTEM_BUS_ADDRESS`/untrusted library paths and enforcing `GDK_BACKEND=wayland`).
  5. Caller membership in the configured admin group (default `wheel`), local active graphical session (for `sudo`), and valid target user (`self` or `root`).
  6. Per-call 192-bit CSPRNG (`getrandom`) nonce challenge-response (`ROOTGATE_CONSENT_V1:<nonce>` -> `CONSENT_OK:<nonce>`) compared in constant time with volatile secret zeroization and fail-closed `PAM_IGNORE` handling.
  Any failure returns `PAM_IGNORE`, falling back seamlessly to standard password authentication.
- **`agent/`** — Unprivileged desktop daemon (`rootgate-agent`, ~369 KiB) started via `systemd --user` (`graphical-session.target`). Exports `org.freedesktop.PolicyKit1.AuthenticationAgent` on System D-Bus (`/dev/xenoo/Rootgate/AuthAgent`), listens for root-only (`SO_PEERCRED uid == 0`) `sudo` consent at `$XDG_RUNTIME_DIR/rootgate/pam.sock`, talks to `/run/polkit/agent-helper.socket` (with legacy `polkit-agent-helper-1` fallback), and renders the CSS-stylizable GTK4 + `gtk4-layer-shell` multi-monitor overlay.
- **`themes/default.css`** — Default GTK4 stylesheet. Copy to `~/.config/rootgate/theme.css` to customize; themes hot-reload automatically on every prompt.
- **`nix/module.nix`** — NixOS module that configures `systemd.user.services.rootgate-agent`, `/etc/pam.d/polkit-1`, `/etc/pam.d/sudo`, and global sudo timestamps declaratively.
- **`system.conf` & `system.lock`** — Zero-Nix reproducible [Vsection](https://github.com/cinderflaer/Vsection) workspace.

> **Security note:** Like Windows UAC consent prompts for administrator accounts, passwordless click-to-approve protects against accidental elevation and untrusted UI spoofing, while a fully compromised same-UID desktop session is not a hard root isolation boundary. Set `passwordlessConsent = false` (or use custom Polkit rules) whenever you want mandatory password authentication.

## Preview & Theme Development

### With Vsection (Zero-Nix)

```bash
vsection run --gui --copy . -- sh -c \
  'cd /work/rootgate && blood test --guard && blood build agent.main --release -o /tmp/rootgate-agent && /tmp/rootgate-agent --demo'
```

### With Nix

```bash
nix build
./result/bin/rootgate-agent --demo
# Or test a custom stylesheet live:
./result/bin/rootgate-agent --demo --theme ~/.config/rootgate/theme.css
```

### CSS Selectors

| Selector | Element |
| --- | --- |
| `window.rootgate-backdrop` | Full-screen dimmed overlay on all monitors |
| `.rootgate-card` | Centered elevation dialog container |
| `.rootgate-badge` | Top privilege badge label |
| `.rootgate-title` | Main headline |
| `.rootgate-message` | Polkit/sudo action message |
| `.rootgate-details` | Metadata container (Action/Service, User, Command) |
| `.rootgate-meta-key` / `.rootgate-meta-val` | Detail key/value labels |
| `.rootgate-command` | Monospaced command/program label |
| `.rootgate-password-box` / `.rootgate-password-entry` | Fallback password/text input (shown only if PAM prompts) |
| `.rootgate-status` / `.rootgate-error` | Inline status and error feedback |
| `button.rootgate-allow` / `button.rootgate-deny` | Action buttons |

## Arch Linux (AUR — Automatic Setup)

Install `rootgate` from the AUR with your preferred helper (`yay`, `paru`, or `makepkg`):

```bash
yay -S rootgate
# or
paru -S rootgate
```

The package builds directly from source with Blood `v0.0.24` + Clang and automatically:

- Installs `/usr/bin/rootgate-agent`, `/usr/lib/security/pam_rootgate.so`, and `/usr/lib/systemd/user/rootgate-agent.service`
- Configures `/etc/pam.d/polkit-1` and `/etc/pam.d/sudo` with `pam_rootgate.so` (cleanly falling back to password authentication over SSH, TTY, or whenever the agent is stopped)
- Installs a 5-minute global sudo timestamp in `/etc/sudoers.d/10-rootgate`
- Enables `rootgate-agent.service` globally for `graphical-session.target`

Disable any conflicting Polkit agent (`hyprpolkitagent`, `polkit-kde-agent`, `polkit-gnome`, etc.), then start the agent immediately (or log out and back in):

```bash
systemctl --user enable --now rootgate-agent.service
```

Inspect, customize, or disable PAM/systemd integration at any time using `rootgate-setup`:

```bash
rootgate-setup status
sudo rootgate-setup enable --group wheel     # or --no-sudo / --no-polkit / --debug
sudo rootgate-setup disable
```

Uninstalling the package (`pacman -R rootgate`) cleanly removes all managed PAM entries and disables the global systemd user unit.

## NixOS Installation (Autostart + Passwordless Consent)

Add `rootgate` to your NixOS flake inputs and enable the module:

```nix
{
  inputs.rootgate.url = "github:cinderflaer/rootgate";

  outputs = { nixpkgs, rootgate, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        rootgate.nixosModules.default
        {
          services.rootgate = {
            enable = true;
            passwordlessConsent = true;
            sudoConsent = true;
            sudoGlobalTimestamp = true; # share 5-min sudo approval across terminals/subshells
            sudoTimestampTimeout = 5;
            allowedGroup = "wheel";
            guardMs = 300;
            # themeFile = ./my-uac-theme.css; # optional; defaults to ~/.config/rootgate/theme.css
          };
        }
      ];
    };
  };
}
```

Disable any conflicting Polkit authentication agent (`polkit-kde-agent`, `polkit-gnome`, `hyprpolkitagent`, etc.) so `rootgate-agent` owns your session's Polkit registration.

## Making Any App Always Start As Root

Point its `.desktop` file to `pkexec`:

```ini
[Desktop Entry]
Name=My Root App
Exec=pkexec /path/to/my-root-app
Type=Application
```

Clicking the app launches it through Polkit, pops up your styled `rootgate` overlay automatically, and starts it as `root` once you click **Allow**.
