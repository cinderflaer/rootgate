//! PAM module (`pam_rootgate.so`) for one-time click-to-approve Polkit consent.
//!
//! Planned flow:
//! 1. Polkit invokes `polkit-agent-helper-1` -> PAM service `polkit-1`.
//! 2. `pam_rootgate` verifies a single-use approval token minted only after explicit
//!    user confirmation in the unprivileged `rootgate-agent` Wayland overlay.
//! 3. Falls back cleanly to standard password/FIDO2 PAM rules if rejected or configured.
