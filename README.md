# rootgate

A stylizable, Windows-UAC-style system-wide Polkit authentication agent for Linux/Wayland.

Instead of typing a root/sudo password on every elevation, `rootgate` intercepts system Polkit elevation requests (`pkexec`, `systemd`, `virt-manager`, etc.) and presents a full-screen dimmed Wayland overlay (`wlr-layer-shell` + GTK4 CSS) with **Allow / Deny** consent.

## Architecture

- **`crates/rootgate-agent`** — Unprivileged desktop daemon implementing `org.freedesktop.PolicyKit1.AuthenticationAgent` over D-Bus and rendering the CSS-stylizable GTK4 + `gtk4-layer-shell` overlay prompt.
- **`crates/pam-rootgate`** — Minimal PAM module (`pam_rootgate.so`) that verifies a single-use, session-bound approval token from `rootgate-agent` (with optional fallback to password/FIDO2 for high-risk actions).
- **`themes/default.css`** — Starter GTK4 stylesheet controlling backdrop dimming, card layout, typography, and Allow/Deny button styling.

## Security Principles

1. **Unprivileged UI:** The GTK4/Wayland prompt never runs as `root`.
2. **Wayland "Secure Desktop" isolation:** Rendered on the `overlay` layer with exclusive keyboard interactivity so unprivileged windows cannot spoof or inject clicks.
3. **Anti-spoofing token verification:** Approval is bound to a single-use Polkit cookie and authenticated session state rather than an open unauthenticated socket.
4. **Optional escalation tiers:** Policy rules can require a password or FIDO2 touch for specific Polkit action IDs while allowing one-click approval for routine admin prompts.

## Development

```bash
nix develop
cargo check
```
