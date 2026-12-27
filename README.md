# rootgate (Blood `v0.0.24` port)

A stylizable, Windows-UAC-style system-wide Polkit and `sudo` elevation agent for Linux/Wayland — ported to **Blood `v0.0.24`** on the `blood-port` branch (keeping the original Rust implementation on `main`).

Instead of typing a root/sudo password on every elevation, `rootgate` intercepts system Polkit requests (`pkexec`, `gparted`, `virt-manager`, `systemctl`, or any custom app wrapped with `pkexec`) and `sudo` requests, presenting a full-screen dimmed Wayland overlay (`wlr-layer-shell` + GTK4 CSS) with **Allow / Deny** consent.

## Architecture (Blood Workspace)

- **`core/`** — 100% Pure Blood (`caps: []`, zero FFI, zero unsafe):
  - `pam_verify.blood`: PAM option parser (`PamConfig`), constant-time equality, hex encoding, `/proc/<pid>/environ` sanitizer, `/proc/<pid>/status` UID/tracer checks, systemd cgroup & logind session verification (`TYPE=wayland|x11`, `CLASS=manager`, `DISPLAY=`), `argv[0]`-spoof-resistant cmdline formatting, and binary ownership/mode checks.
  - `helper_proto.blood`: Polkit agent-helper protocol line parser, `\xHH`/`\\`/`\n`/`\t` unescaper, 16–128 char lowercase hex nonce validator, and command detail extractor.
  - `pam_sock_proto.blood`: `ROOTGATE_PAM_V1` Unix socket protocol parser/formatter.
  - `dbus_wire.blood`: Pure Blood D-Bus v1 binary wire encoder/decoder + SASL `EXTERNAL` framing (`Hello`, `login1.Manager.GetUser`, `Properties.Get("Display")`, `RegisterAuthenticationAgent`, `UnregisterAuthenticationAgent`, `BeginAuthentication`, `CancelAuthentication`, `Ping`, `Introspect`).
  - `prompt_state.blood`: Pure Blood elevation scheduler supporting FIFO queueing (cap 16), live stacking of concurrent same-service/user `sudo` prompts onto one card, and the 1500ms post-Allow burst grace window.
  - `cli.blood` & `default_theme.blood`: CLI parser (`--theme`, `--guard-ms`, `--demo`, `--demo-password`, `-V`, `-h`) and bundled `themes/default.css`.
- **`pam_rootgate/`** — Blood `--emit cdylib` (`pam_rootgate.so`, ~238 KiB) exporting `pam_sm_authenticate` and `pam_sm_setcred` with a fail-closed C trampoline (maps Blood trap unwind `0` and all errors to `PAM_IGNORE = 25`), supporting both `mode=conv` (`/etc/pam.d/polkit-1`) and `mode=socket` (`/etc/pam.d/sudo`) with `O_DIRECTORY | O_NOFOLLOW` pinned `/proc/<pid>` and `/run/user/<uid>/rootgate/pam.sock` verification, 192-bit CSPRNG `getrandom()` nonces, constant-time checks, and volatile secret zeroization.
- **`agent/`** — Blood executable (`rootgate-agent`, ~364 KiB):
  - `polkit.blood`: System D-Bus Polkit authentication agent (`/dev/xenoo/Rootgate/AuthAgent`) over `/run/dbus/system_bus_socket`.
  - `pam_sock.blood`: Root-only (`SO_PEERCRED uid == 0`) Unix socket server at `$XDG_RUNTIME_DIR/rootgate/pam.sock` guarded by `flock(pam.lock)` with live peer EOF (`Ctrl+C`) cancellation.
  - `helper.blood`: Polkit helper client (`/run/polkit/agent-helper.socket` with legacy setuid `polkit-agent-helper-1` fallback) and thread-safe cancellation.
  - `ui.blood` + `c/gtk_ui_shim.c`: Coordinator thread driving a thin, header-free GTK4 + `gtk4-layer-shell` overlay bridge on the GLib main thread with 100% `.rootgate-*` CSS selector compatibility and per-prompt `~/.config/rootgate/theme.css` hot-reload.
- **`themes/default.css`** — Default GTK4 stylesheet (identical to `main`).
- **`system.conf` & `system.lock`** — Zero-Nix reproducible [Vsection](https://github.com/cinderflaer/Vsection) workspace with Blood `0.0.24`, Clang 21, GTK4, `gtk4-layer-shell`, GLib, Wayland, and Linux-PAM.

## Build & Test with Vsection (Zero-Nix)

```bash
vsection up --name rootgate-dev --gui
vsection exec rootgate-dev --cwd /work -- blood test --guard
vsection exec rootgate-dev --cwd /work -- blood check
vsection exec rootgate-dev --cwd /work -- blood lint
vsection exec rootgate-dev --cwd /work -- blood build pam_rootgate --release --emit cdylib --rt-prefix rgpam -o build/pam_rootgate.so
vsection exec rootgate-dev --cwd /work -- blood build agent.main --release -o build/rootgate-agent
vsection exec rootgate-dev --cwd /work -- ./build/rootgate-agent --demo
vsection down rootgate-dev
```

## Build with Nix DevShell

```bash
nix develop
blood test --guard && blood check && blood lint
blood build pam_rootgate --release --emit cdylib --rt-prefix rgpam -o build/pam_rootgate.so
blood build agent.main --release -o build/rootgate-agent
./build/rootgate-agent --demo
```

### CSS Selectors

| Selector | Element |
| --- | --- |
| `window.rootgate-backdrop` | Full-screen dimmed overlay on all monitors |
| `.rootgate-card` | Centered elevation dialog container |
| `.rootgate-badge` | Top privilege badge label |
| `.rootgate-title` | Main headline |
| `.rootgate-message` | Polkit action message |
| `.rootgate-details` | Metadata container (Action/Service, User, Command) |
| `.rootgate-meta-key` / `.rootgate-meta-val` | Detail key/value labels |
| `.rootgate-command` | Monospaced command/program label |
| `.rootgate-password-box` / `.rootgate-password-entry` | Fallback password/text input (shown only if PAM prompts) |
| `.rootgate-status` / `.rootgate-error` | Inline status and error feedback |
| `button.rootgate-allow` / `button.rootgate-deny` | Action buttons |
