use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gtk4::gdk;
use gtk4::gio::prelude::ListModelExt;
use gtk4::glib;
use gtk4::prelude::*;
use gtk4::{
    Align, Application, ApplicationWindow, Box as GtkBox, Button, CssProvider, Entry,
    EventControllerKey, Label, Orientation, PasswordEntry, PolicyType, ScrolledWindow, Separator,
};
use gtk4_layer_shell::{Edge, KeyboardMode, Layer, LayerShell};
use tokio::sync::oneshot;

use crate::helper::{run_helper_session, zeroize_string, CancelHandle, HelperOutcome};
use crate::polkit::{AuthDecision, AuthKind, AuthRequest, UiCommand};

const BUNDLED_DEFAULT_CSS: &str = include_str!("../../../themes/default.css");
const MAX_QUEUED_REQUESTS: usize = 16;
/// Short post-Allow window to absorb parallel `sudo` processes that already passed
/// sudo's timestamp check before the winning process wrote `/run/sudo/ts/<user>`.
const DIRECT_PAM_BURST_GRACE: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone)]
pub struct UiConfig {
    pub theme_override: Option<PathBuf>,
    pub guard_ms: u64,
}

enum WorkerToUi {
    Prompt {
        message: String,
        echo: bool,
        reply: mpsc::Sender<Option<String>>,
    },
    Status {
        message: String,
        is_error: bool,
    },
    Done(Result<HelperOutcome, String>),
}

type AuthCompletion = oneshot::Sender<AuthDecision>;
type PromptReplySlot = Rc<RefCell<Option<mpsc::Sender<Option<String>>>>>;
type CancelSlot = Rc<RefCell<Option<CancelHandle>>>;

struct QueuedAuth {
    request: AuthRequest,
    completion: AuthCompletion,
}

struct StackedEntry {
    cookie: String,
    completion: Option<AuthCompletion>,
    cmd_row: Option<GtkBox>,
}

struct ActivePrompt {
    prompt_id: u64,
    /// `(service, target_user)` when this overlay supports live stacking of concurrent DirectPam requests.
    stack_key: Option<(String, String)>,
    stacked: Vec<StackedEntry>,
    windows: Vec<ApplicationWindow>,
    badge_label: Label,
    commands_box: GtkBox,
    allow_btn: Button,
    deny_btn: Button,
    guard_gen: Rc<Cell<u64>>,
    pending_prompt_reply: PromptReplySlot,
    active_cancel: CancelSlot,
}

impl ActivePrompt {
    fn update_stack_labels(&self) {
        let count = self.stacked.len();
        if let Some((service, _)) = &self.stack_key {
            let base = if service == "sudo" {
                "SUDO ELEVATION".to_string()
            } else {
                format!("{} ELEVATION", service.to_ascii_uppercase())
            };
            if count > 1 {
                self.badge_label.set_text(&format!("{base} · {count} REQUESTS"));
                self.allow_btn.set_label(&format!("Allow All ({count})"));
                self.deny_btn.set_label("Deny All");
            } else {
                self.badge_label.set_text(&base);
                self.allow_btn.set_label("Allow");
                self.deny_btn.set_label("Deny");
            }
        }
    }

    fn arm_guard(&self, guard_ms: u64) {
        if guard_ms == 0 {
            return;
        }
        let next_gen = self.guard_gen.get().wrapping_add(1);
        self.guard_gen.set(next_gen);
        self.allow_btn.set_sensitive(false);

        let allow_ref = self.allow_btn.clone();
        let gen_ref = self.guard_gen.clone();
        glib::timeout_add_local_once(Duration::from_millis(guard_ms), move || {
            if gen_ref.get() == next_gen {
                allow_ref.set_sensitive(true);
            }
        });
    }

    fn close_all(&mut self, decision: AuthDecision) {
        if let Some(cancel) = self.active_cancel.borrow_mut().take() {
            cancel.cancel();
        }
        if let Some(tx) = self.pending_prompt_reply.borrow_mut().take() {
            let _ = tx.send(None);
        }
        for win in self.windows.drain(..) {
            win.set_visible(false);
            win.destroy();
        }
        for mut entry in self.stacked.drain(..) {
            if let Some(completion) = entry.completion.take() {
                let _ = completion.send(decision.clone());
            }
        }
    }
}

pub struct PromptController {
    app: Application,
    config: UiConfig,
    css_provider: CssProvider,
    next_prompt_id: Cell<u64>,
    active: RefCell<Option<ActivePrompt>>,
    queue: RefCell<VecDeque<QueuedAuth>>,
    recent_pam_approvals: RefCell<HashMap<(String, String), Instant>>,
    exit_code: Rc<Cell<i32>>,
}

impl PromptController {
    pub fn new(app: Application, config: UiConfig, exit_code: Rc<Cell<i32>>) -> Rc<Self> {
        let css_provider = CssProvider::new();
        if let Some(display) = gdk::Display::default() {
            gtk4::style_context_add_provider_for_display(
                &display,
                &css_provider,
                gtk4::STYLE_PROVIDER_PRIORITY_USER,
            );
        }
        let controller = Rc::new(Self {
            app,
            config,
            css_provider,
            next_prompt_id: Cell::new(1),
            active: RefCell::new(None),
            queue: RefCell::new(VecDeque::new()),
            recent_pam_approvals: RefCell::new(HashMap::new()),
            exit_code,
        });
        controller.reload_theme();
        controller
    }

    pub fn reload_theme(&self) {
        let css = resolve_theme_css(self.config.theme_override.as_deref());
        self.css_provider.load_from_string(&css);
    }

    pub fn handle_command(self: &Rc<Self>, cmd: UiCommand) {
        match cmd {
            UiCommand::BeginAuth {
                request,
                completion,
            } => {
                // If an active DirectPam (e.g. sudo) overlay is open for the same service + user,
                // stack the incoming command live onto the same card so 1 click approves all.
                if let AuthKind::DirectPam { ref service } = request.kind {
                    let mut active_borrow = self.active.borrow_mut();
                    if let Some(active) = active_borrow.as_mut() {
                        if active
                            .stack_key
                            .as_ref()
                            .is_some_and(|(s, u)| s == service && u == &request.target_user)
                        {
                            if active.stacked.len() >= MAX_QUEUED_REQUESTS {
                                let _ = completion.send(AuthDecision::Aborted(
                                    "Too many stacked elevation requests".to_string(),
                                ));
                                return;
                            }
                            let cmd_text = request
                                .command
                                .as_deref()
                                .unwrap_or(service.as_str());
                            let idx = active.stacked.len() + 1;
                            let row = meta_row(&format!("#{idx}"), cmd_text, true);
                            active.commands_box.append(&row);
                            active.stacked.push(StackedEntry {
                                cookie: request.cookie.clone(),
                                completion: Some(completion),
                                cmd_row: Some(row),
                            });
                            active.update_stack_labels();
                            // Re-arm anti-bait-and-switch guard whenever a new command joins.
                            active.arm_guard(self.config.guard_ms);
                            return;
                        }
                    } else {
                        // Absorb in-flight parallel sudo calls that raced past sudo's timestamp
                        // check milliseconds before the previous Allow wrote `/run/sudo/ts/<user>`.
                        let key = (service.clone(), request.target_user.clone());
                        let within_grace = self
                            .recent_pam_approvals
                            .borrow()
                            .get(&key)
                            .is_some_and(|t| t.elapsed() <= DIRECT_PAM_BURST_GRACE);
                        if within_grace {
                            let _ = completion.send(AuthDecision::Approved);
                            return;
                        }
                    }
                }

                if self.active.borrow().is_some() {
                    let mut q = self.queue.borrow_mut();
                    if q.len() >= MAX_QUEUED_REQUESTS {
                        let _ = completion.send(AuthDecision::Aborted(
                            "Too many pending elevation requests".to_string(),
                        ));
                    } else {
                        q.push_back(QueuedAuth {
                            request,
                            completion,
                        });
                    }
                } else {
                    self.present_request(request, completion, false, false);
                }
            }
            UiCommand::CancelAuth { cookie } => {
                let mut should_close_active = false;
                {
                    let mut active_borrow = self.active.borrow_mut();
                    if let Some(active) = active_borrow.as_mut() {
                        if let Some(pos) = active.stacked.iter().position(|e| e.cookie == cookie) {
                            let mut removed = active.stacked.remove(pos);
                            if let Some(row) = removed.cmd_row.take() {
                                active.commands_box.remove(&row);
                            }
                            if let Some(tx) = removed.completion.take() {
                                let _ = tx.send(AuthDecision::Aborted(
                                    "Authentication cancelled".to_string(),
                                ));
                            }
                            if active.stacked.is_empty() {
                                should_close_active = true;
                            } else {
                                active.update_stack_labels();
                            }
                        }
                    }
                }
                if should_close_active {
                    let active = self.active.borrow_mut().take();
                    if let Some(mut active) = active {
                        active.close_all(AuthDecision::Aborted(
                            "Authentication cancelled".to_string(),
                        ));
                    }
                    self.present_next_queued();
                } else {
                    let mut q = self.queue.borrow_mut();
                    q.retain(|item| item.request.cookie != cookie);
                }
            }
            UiCommand::Quit { exit_code } => {
                self.exit_code.set(exit_code);
                let active = self.active.borrow_mut().take();
                if let Some(mut active) = active {
                    active.close_all(AuthDecision::Aborted("Agent shutting down".to_string()));
                }
                let queued: Vec<_> = self.queue.borrow_mut().drain(..).collect();
                for item in queued {
                    let _ = item
                        .completion
                        .send(AuthDecision::Aborted("Agent shutting down".to_string()));
                }
                self.app.quit();
            }
        }
    }

    pub fn show_demo(self: &Rc<Self>, password_mode: bool) {
        let request = AuthRequest {
            kind: AuthKind::DirectPam {
                service: "sudo".to_string(),
            },
            action_id: "pam.sudo".to_string(),
            message: "A terminal command requested administrator privileges.".to_string(),
            command: Some("sudo gparted /dev/nvme0n1".to_string()),
            cookie: "demo-cookie".to_string(),
            target_user: std::env::var("USER").unwrap_or_else(|_| "root".to_string()),
        };
        let (tx, _rx) = oneshot::channel();
        self.present_request(request, tx, true, password_mode);
    }

    fn present_next_queued(self: &Rc<Self>) {
        let next = self.queue.borrow_mut().pop_front();
        if let Some(QueuedAuth {
            request,
            completion,
        }) = next
        {
            self.present_request(request, completion, false, false);
        }
    }

    fn finish_active_by_id(
        self: &Rc<Self>,
        prompt_id: u64,
        decision: AuthDecision,
        demo: bool,
    ) {
        let is_same = self
            .active
            .borrow()
            .as_ref()
            .map(|a| a.prompt_id == prompt_id)
            .unwrap_or(false);
        if !is_same {
            return;
        }
        let active = self.active.borrow_mut().take();
        if let Some(mut active) = active {
            if !demo {
                if let Some(key) = active.stack_key.clone() {
                    let mut map = self.recent_pam_approvals.borrow_mut();
                    if matches!(decision, AuthDecision::Approved) {
                        map.insert(key, Instant::now());
                    } else {
                        map.remove(&key);
                    }
                }
            }
            active.close_all(decision);
        }
        if demo {
            self.app.quit();
        } else {
            self.present_next_queued();
        }
    }

    fn present_request(
        self: &Rc<Self>,
        request: AuthRequest,
        completion: AuthCompletion,
        demo: bool,
        demo_password: bool,
    ) {
        // Hot-reload theme CSS on every prompt so style edits apply instantly.
        self.reload_theme();

        let prompt_id = self.next_prompt_id.get();
        self.next_prompt_id.set(prompt_id.wrapping_add(1));

        let use_layer_shell = gtk4_layer_shell::is_supported();
        let mut windows = Vec::new();

        // Build primary overlay window with the UAC card.
        // resizable(true) is required so GTK4 stretches anchored layer-shell surfaces
        // across full monitor dimensions instead of pinning a tiny box at (0, 0).
        let main_win = ApplicationWindow::builder()
            .application(&self.app)
            .title("rootgate")
            .decorated(false)
            .resizable(true)
            .build();

        let monitors: Vec<gdk::Monitor> = gdk::Display::default()
            .map(|d| {
                let model = d.monitors();
                (0..model.n_items())
                    .filter_map(|i| model.item(i).and_then(|o| o.downcast::<gdk::Monitor>().ok()))
                    .collect()
            })
            .unwrap_or_default();

        if use_layer_shell {
            for monitor in &monitors {
                let dim_win = ApplicationWindow::builder()
                    .application(&self.app)
                    .decorated(false)
                    .resizable(true)
                    .build();
                dim_win.add_css_class("rootgate-backdrop");
                let empty_surface = GtkBox::new(Orientation::Vertical, 0);
                empty_surface.set_hexpand(true);
                empty_surface.set_vexpand(true);
                dim_win.set_child(Some(&empty_surface));
                configure_overlay_window(&dim_win, KeyboardMode::None);
                dim_win.set_monitor(Some(monitor));
                windows.push(dim_win);
            }

            main_win.add_css_class("rootgate-card-layer");
            configure_overlay_window(&main_win, KeyboardMode::Exclusive);
        } else {
            main_win.add_css_class("rootgate-backdrop");
        }

        // Center container
        let root_center = GtkBox::new(Orientation::Vertical, 0);
        root_center.set_halign(Align::Center);
        root_center.set_valign(Align::Center);
        root_center.set_hexpand(true);
        root_center.set_vexpand(true);

        let card = GtkBox::new(Orientation::Vertical, 14);
        card.add_css_class("rootgate-card");

        // Header: sharp vertical terracotta accent + clean typography
        let header = GtkBox::new(Orientation::Vertical, 8);
        header.add_css_class("rootgate-header");

        let header_top = GtkBox::new(Orientation::Horizontal, 12);
        header_top.set_valign(Align::Center);

        let accent_bar = GtkBox::new(Orientation::Vertical, 0);
        accent_bar.add_css_class("rootgate-accent-bar");
        accent_bar.set_vexpand(true);
        header_top.append(&accent_bar);

        let title_col = GtkBox::new(Orientation::Vertical, 2);
        title_col.set_valign(Align::Center);
        title_col.set_hexpand(true);

        let (badge_text, headline_text, stack_key) = match &request.kind {
            AuthKind::DirectPam { service } if service == "sudo" => (
                "SUDO ELEVATION".to_string(),
                "Allow this command to run as root?",
                Some((service.clone(), request.target_user.clone())),
            ),
            AuthKind::DirectPam { service } => (
                format!("{} ELEVATION", service.to_ascii_uppercase()),
                "Allow this action with administrator rights?",
                Some((service.clone(), request.target_user.clone())),
            ),
            AuthKind::Polkit => (
                "ROOT ELEVATION".to_string(),
                "Allow this app to run with root rights?",
                None,
            ),
        };

        let badge = Label::new(Some(&badge_text));
        badge.add_css_class("rootgate-badge");
        badge.set_halign(Align::Start);

        let title = Label::new(Some(headline_text));
        title.add_css_class("rootgate-title");
        title.set_halign(Align::Start);
        title.set_wrap(true);
        title.set_max_width_chars(48);
        title.set_xalign(0.0);

        title_col.append(&badge);
        title_col.append(&title);
        header_top.append(&title_col);

        let cleaned_msg = request.message.replace('`', "");
        let message_lbl = Label::new(Some(&cleaned_msg));
        message_lbl.add_css_class("rootgate-message");
        message_lbl.set_halign(Align::Start);
        message_lbl.set_wrap(true);
        message_lbl.set_max_width_chars(62);
        message_lbl.set_lines(3);
        message_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        message_lbl.set_xalign(0.0);

        header.append(&header_top);
        header.append(&message_lbl);
        card.append(&header);

        // Details box inside bounded ScrolledWindow so long/stacked commands cannot push buttons off-screen.
        let details_box = GtkBox::new(Orientation::Vertical, 4);
        details_box.add_css_class("rootgate-details");

        let commands_box = GtkBox::new(Orientation::Vertical, 2);
        let first_cmd_row = request.command.as_deref().map(|cmd| {
            let r = meta_row("Command", cmd, true);
            commands_box.append(&r);
            r
        });
        details_box.append(&commands_box);

        match &request.kind {
            AuthKind::DirectPam { service } => {
                details_box.append(&meta_row("Service", service, false));
            }
            AuthKind::Polkit => {
                details_box.append(&meta_row("Action", &request.action_id, false));
            }
        }
        details_box.append(&meta_row("User", &request.target_user, false));

        let details_scroll = ScrolledWindow::builder()
            .hscrollbar_policy(PolicyType::Never)
            .vscrollbar_policy(PolicyType::Automatic)
            .propagate_natural_height(true)
            .max_content_height(220)
            .child(&details_box)
            .build();
        details_scroll.add_css_class("rootgate-scroll");
        card.append(&details_scroll);

        // Password / text fallback container (hidden unless PAM prompts for input).
        let prompt_box = GtkBox::new(Orientation::Vertical, 6);
        prompt_box.add_css_class("rootgate-password-box");
        prompt_box.set_visible(demo_password);

        let prompt_label = Label::new(Some("Password:"));
        prompt_label.add_css_class("rootgate-meta-key");
        prompt_label.set_halign(Align::Start);

        let password_entry = PasswordEntry::new();
        password_entry.add_css_class("rootgate-password-entry");
        password_entry.set_show_peek_icon(true);

        let text_entry = Entry::new();
        text_entry.add_css_class("rootgate-password-entry");
        text_entry.set_visible(false);

        prompt_box.append(&prompt_label);
        prompt_box.append(&password_entry);
        prompt_box.append(&text_entry);
        card.append(&prompt_box);

        // Status / Error line
        let status_label = Label::new(None);
        status_label.add_css_class("rootgate-status");
        status_label.set_halign(Align::Start);
        status_label.set_wrap(true);
        status_label.set_max_width_chars(62);
        status_label.set_xalign(0.0);
        status_label.set_visible(false);
        card.append(&status_label);

        // Divider + Footer action bar
        let divider = Separator::new(Orientation::Horizontal);
        divider.add_css_class("rootgate-divider");
        card.append(&divider);

        let footer = GtkBox::new(Orientation::Horizontal, 12);
        footer.add_css_class("rootgate-footer");
        footer.set_valign(Align::Center);

        let hint = Label::new(Some("Esc to deny"));
        hint.add_css_class("rootgate-hint");
        hint.set_halign(Align::Start);
        hint.set_hexpand(true);
        footer.append(&hint);

        let actions = GtkBox::new(Orientation::Horizontal, 10);
        actions.add_css_class("rootgate-actions");
        actions.set_halign(Align::End);

        let deny_btn = Button::with_label("Deny");
        deny_btn.add_css_class("rootgate-deny");

        let allow_btn = Button::with_label(if demo_password {
            "Authenticate"
        } else {
            "Allow"
        });
        allow_btn.add_css_class("rootgate-allow");

        actions.append(&deny_btn);
        actions.append(&allow_btn);
        footer.append(&actions);
        card.append(&footer);

        root_center.append(&card);
        main_win.set_child(Some(&root_center));

        windows.insert(0, main_win.clone());

        for win in &windows {
            let this = self.clone();
            win.connect_close_request(move |_| {
                this.finish_active_by_id(
                    prompt_id,
                    AuthDecision::UserDenied("Denied by user".to_string()),
                    demo,
                );
                glib::Propagation::Stop
            });
        }

        let pending_prompt_reply: PromptReplySlot = Rc::new(RefCell::new(None));
        let active_cancel: CancelSlot = Rc::new(RefCell::new(None));
        let prompt_echo_mode = Rc::new(RefCell::new(false));
        let guard_gen = Rc::new(Cell::new(0u64));

        let active_prompt = ActivePrompt {
            prompt_id,
            stack_key,
            stacked: vec![StackedEntry {
                cookie: request.cookie.clone(),
                completion: Some(completion),
                cmd_row: first_cmd_row,
            }],
            windows: windows.clone(),
            badge_label: badge,
            commands_box,
            allow_btn: allow_btn.clone(),
            deny_btn: deny_btn.clone(),
            guard_gen,
            pending_prompt_reply: pending_prompt_reply.clone(),
            active_cancel: active_cancel.clone(),
        };
        active_prompt.arm_guard(self.config.guard_ms);
        *self.active.borrow_mut() = Some(active_prompt);

        // Escape key denies immediately.
        let key_ctrl = EventControllerKey::new();
        {
            let this = self.clone();
            key_ctrl.connect_key_pressed(move |_, key, _, _| {
                if key == gdk::Key::Escape {
                    this.finish_active_by_id(
                        prompt_id,
                        AuthDecision::UserDenied("Denied by user".to_string()),
                        demo,
                    );
                    return glib::Propagation::Stop;
                }
                glib::Propagation::Proceed
            });
        }
        main_win.add_controller(key_ctrl);

        // Deny click handler.
        {
            let this = self.clone();
            deny_btn.connect_clicked(move |_| {
                this.finish_active_by_id(
                    prompt_id,
                    AuthDecision::UserDenied("Denied by user".to_string()),
                    demo,
                );
            });
        }

        // Submit helper for password/text fallback entries.
        let submit_prompt_input = {
            let pending_reply = pending_prompt_reply.clone();
            let echo_mode = prompt_echo_mode.clone();
            let password_entry = password_entry.clone();
            let text_entry = text_entry.clone();
            let allow_btn = allow_btn.clone();
            let status_label = status_label.clone();
            Rc::new(move || {
                if let Some(tx) = pending_reply.borrow_mut().take() {
                    let mut text = if *echo_mode.borrow() {
                        let s = text_entry.text().to_string();
                        text_entry.set_text("");
                        s
                    } else {
                        let s = password_entry.text().to_string();
                        password_entry.set_text("");
                        s
                    };
                    allow_btn.set_sensitive(false);
                    status_label.remove_css_class("rootgate-error");
                    status_label.set_text("Verifying...");
                    status_label.set_visible(true);
                    if tx.send(Some(std::mem::take(&mut text))).is_err() {
                        zeroize_string(&mut text);
                    }
                }
            })
        };

        {
            let submit = submit_prompt_input.clone();
            password_entry.connect_activate(move |_| submit());
        }
        {
            let submit = submit_prompt_input.clone();
            text_entry.connect_activate(move |_| submit());
        }

        // Allow click handler.
        {
            let this = self.clone();
            let req = request.clone();
            let pending_reply = pending_prompt_reply.clone();
            let active_cancel_c = active_cancel.clone();
            let echo_mode = prompt_echo_mode.clone();
            let prompt_box = prompt_box.clone();
            let prompt_label = prompt_label.clone();
            let password_entry = password_entry.clone();
            let text_entry = text_entry.clone();
            let status_label = status_label.clone();
            let allow_btn_c = allow_btn.clone();
            let submit = submit_prompt_input.clone();

            allow_btn.connect_clicked(move |_| {
                if pending_reply.borrow().is_some() {
                    submit();
                    return;
                }

                if demo {
                    this.finish_active_by_id(prompt_id, AuthDecision::Approved, true);
                    return;
                }

                if matches!(req.kind, AuthKind::DirectPam { .. }) {
                    this.finish_active_by_id(prompt_id, AuthDecision::Approved, false);
                    return;
                }

                allow_btn_c.set_sensitive(false);
                prompt_box.set_visible(false);
                password_entry.set_text("");
                text_entry.set_text("");
                status_label.remove_css_class("rootgate-error");
                status_label.set_text("Authorizing...");
                status_label.set_visible(true);

                if let Some(prev) = active_cancel_c.borrow_mut().take() {
                    prev.cancel();
                }
                let cancel_handle = CancelHandle::new();
                *active_cancel_c.borrow_mut() = Some(cancel_handle.clone());

                let (worker_tx, worker_rx) = async_channel::unbounded::<WorkerToUi>();
                let target_user = req.target_user.clone();
                let cookie = req.cookie.clone();

                std::thread::spawn(move || {
                    let result = run_helper_session(
                        &target_user,
                        &cookie,
                        &cancel_handle,
                        |msg, echo| {
                            let (reply_tx, reply_rx) = mpsc::channel();
                            if worker_tx
                                .send_blocking(WorkerToUi::Prompt {
                                    message: msg.to_string(),
                                    echo,
                                    reply: reply_tx,
                                })
                                .is_err()
                            {
                                return None;
                            }
                            reply_rx.recv().ok().flatten()
                        },
                        |msg, is_error| {
                            let _ = worker_tx.send_blocking(WorkerToUi::Status {
                                message: msg.to_string(),
                                is_error,
                            });
                        },
                    );
                    let _ = worker_tx.send_blocking(WorkerToUi::Done(result));
                });

                let this_c = this.clone();
                let pending_reply_c = pending_reply.clone();
                let echo_mode_c = echo_mode.clone();
                let prompt_box_c = prompt_box.clone();
                let prompt_label_c = prompt_label.clone();
                let password_entry_c = password_entry.clone();
                let text_entry_c = text_entry.clone();
                let status_label_c = status_label.clone();
                let allow_btn_done = allow_btn_c.clone();

                glib::MainContext::default().spawn_local(async move {
                    while let Ok(ev) = worker_rx.recv().await {
                        match ev {
                            WorkerToUi::Prompt {
                                message,
                                echo,
                                reply,
                            } => {
                                *echo_mode_c.borrow_mut() = echo;
                                *pending_reply_c.borrow_mut() = Some(reply);
                                prompt_label_c.set_text(&message);
                                prompt_box_c.set_visible(true);
                                password_entry_c.set_visible(!echo);
                                text_entry_c.set_visible(echo);
                                status_label_c.set_visible(false);
                                allow_btn_done.set_label("Authenticate");
                                allow_btn_done.set_sensitive(true);
                                if echo {
                                    text_entry_c.grab_focus();
                                } else {
                                    password_entry_c.grab_focus();
                                }
                            }
                            WorkerToUi::Status { message, is_error } => {
                                if is_error {
                                    status_label_c.add_css_class("rootgate-error");
                                } else {
                                    status_label_c.remove_css_class("rootgate-error");
                                }
                                status_label_c.set_text(&message);
                                status_label_c.set_visible(true);
                            }
                            WorkerToUi::Done(outcome) => {
                                *pending_reply_c.borrow_mut() = None;
                                match outcome {
                                    Ok(HelperOutcome::Success) => {
                                        this_c.finish_active_by_id(
                                            prompt_id,
                                            AuthDecision::Approved,
                                            false,
                                        );
                                        break;
                                    }
                                    Ok(HelperOutcome::Cancelled) => {
                                        break;
                                    }
                                    Ok(HelperOutcome::Failure(reason)) => {
                                        prompt_box_c.set_visible(false);
                                        password_entry_c.set_text("");
                                        text_entry_c.set_text("");
                                        let msg = reason
                                            .unwrap_or_else(|| "Authentication failed".to_string());
                                        status_label_c.add_css_class("rootgate-error");
                                        status_label_c.set_text(&msg);
                                        status_label_c.set_visible(true);
                                        allow_btn_done.set_label("Retry");
                                        allow_btn_done.set_sensitive(true);
                                        break;
                                    }
                                    Err(err) => {
                                        prompt_box_c.set_visible(false);
                                        password_entry_c.set_text("");
                                        text_entry_c.set_text("");
                                        status_label_c.add_css_class("rootgate-error");
                                        status_label_c.set_text(&err);
                                        status_label_c.set_visible(true);
                                        allow_btn_done.set_label("Retry");
                                        allow_btn_done.set_sensitive(true);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            });
        }

        // Present all overlay windows (dimmed backdrops first, primary card on top).
        for win in windows.iter().rev() {
            win.present();
        }
        if demo_password {
            password_entry.grab_focus();
        } else {
            deny_btn.grab_focus();
        }
    }
}

fn configure_overlay_window(win: &ApplicationWindow, keyboard: KeyboardMode) {
    win.init_layer_shell();
    win.set_namespace(Some("rootgate"));
    win.set_layer(Layer::Overlay);
    win.set_anchor(Edge::Top, true);
    win.set_anchor(Edge::Bottom, true);
    win.set_anchor(Edge::Left, true);
    win.set_anchor(Edge::Right, true);
    win.set_exclusive_zone(-1);
    win.set_keyboard_mode(keyboard);
}

fn meta_row(key: &str, value: &str, monospace: bool) -> GtkBox {
    let row = GtkBox::new(Orientation::Horizontal, 12);
    row.add_css_class("rootgate-meta-row");
    row.set_valign(Align::Start);

    let k = Label::new(Some(key));
    k.add_css_class("rootgate-meta-key");
    k.set_halign(Align::Start);
    k.set_xalign(0.0);
    k.set_valign(Align::Start);

    let v = Label::new(Some(value));
    v.add_css_class(if monospace {
        "rootgate-command"
    } else {
        "rootgate-meta-val"
    });
    v.set_halign(Align::Start);
    v.set_hexpand(true);
    v.set_wrap(true);
    v.set_wrap_mode(gtk4::pango::WrapMode::WordChar);
    v.set_max_width_chars(48);
    v.set_xalign(0.0);

    row.append(&k);
    row.append(&v);
    row
}

pub fn default_user_theme_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return Some(PathBuf::from(xdg).join("rootgate").join("theme.css"));
        }
    }
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".config").join("rootgate").join("theme.css"))
}

pub fn resolve_theme_css(override_path: Option<&Path>) -> String {
    if let Some(path) = override_path {
        if let Ok(css) = std::fs::read_to_string(path) {
            return css;
        }
        eprintln!(
            "rootgate-agent: failed to read theme '{}', falling back to default",
            path.display()
        );
    } else if let Some(user_path) = default_user_theme_path() {
        if let Ok(css) = std::fs::read_to_string(&user_path) {
            return css;
        }
    }
    BUNDLED_DEFAULT_CSS.to_string()
}
