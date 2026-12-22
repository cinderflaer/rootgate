use std::collections::HashMap;
use std::ffi::CStr;
use std::mem;
use std::ptr;
use std::sync::Arc;

use tokio::sync::{oneshot, Mutex};
use zbus::zvariant::{OwnedValue, Value};
use zbus::{interface, Connection, DBusError, Proxy};

use crate::helper::extract_command_summary;

pub const AGENT_OBJECT_PATH: &str = "/dev/xenoo/Rootgate/AuthAgent";

#[derive(Debug, DBusError)]
#[zbus(prefix = "org.freedesktop.PolicyKit1.Error")]
enum PolkitError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Failed(String),
    Cancelled(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthKind {
    Polkit,
    DirectPam { service: String },
}

#[derive(Debug, Clone)]
pub struct AuthRequest {
    pub kind: AuthKind,
    pub action_id: String,
    pub message: String,
    pub command: Option<String>,
    pub cookie: String,
    pub target_user: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    Approved,
    UserDenied(String),
    Aborted(String),
}

#[derive(Debug)]
pub enum UiCommand {
    BeginAuth {
        request: AuthRequest,
        completion: oneshot::Sender<AuthDecision>,
    },
    CancelAuth {
        cookie: String,
    },
    Quit {
        exit_code: i32,
    },
}

struct PendingEntry {
    cancel_tx: Option<oneshot::Sender<()>>,
}

struct PolkitAgentIface {
    ui_tx: async_channel::Sender<UiCommand>,
    pending: Arc<Mutex<HashMap<String, PendingEntry>>>,
}

#[interface(name = "org.freedesktop.PolicyKit1.AuthenticationAgent")]
impl PolkitAgentIface {
    async fn begin_authentication(
        &self,
        action_id: String,
        message: String,
        _icon_name: String,
        details: HashMap<String, String>,
        cookie: String,
        identities: Vec<(String, HashMap<String, OwnedValue>)>,
    ) -> Result<(), PolkitError> {
        let target_user = resolve_preferred_identity(&identities)
            .ok_or_else(|| PolkitError::Failed("no valid unix-user identity provided".into()))?;

        let command = extract_command_summary(&details);
        let request = AuthRequest {
            kind: AuthKind::Polkit,
            action_id,
            message,
            command,
            cookie: cookie.clone(),
            target_user,
        };

        let (completion_tx, completion_rx) = oneshot::channel();
        let (cancel_tx, mut cancel_rx) = oneshot::channel();

        {
            let mut map = self.pending.lock().await;
            map.insert(
                cookie.clone(),
                PendingEntry {
                    cancel_tx: Some(cancel_tx),
                },
            );
        }

        if self
            .ui_tx
            .send(UiCommand::BeginAuth {
                request,
                completion: completion_tx,
            })
            .await
            .is_err()
        {
            let mut map = self.pending.lock().await;
            map.remove(&cookie);
            return Err(PolkitError::Failed("UI event loop unavailable".into()));
        }

        let result = tokio::select! {
            res = completion_rx => {
                match res {
                    Ok(AuthDecision::Approved) => Ok(()),
                    Ok(AuthDecision::UserDenied(reason)) => Err(PolkitError::Cancelled(reason)),
                    Ok(AuthDecision::Aborted(reason)) => Err(PolkitError::Cancelled(reason)),
                    Err(_) => Err(PolkitError::Cancelled("authentication session dropped".into())),
                }
            }
            _ = &mut cancel_rx => {
                Ok(())
            }
        };

        let mut map = self.pending.lock().await;
        map.remove(&cookie);
        result
    }

    async fn cancel_authentication(&self, cookie: String) -> zbus::fdo::Result<()> {
        let entry = {
            let mut map = self.pending.lock().await;
            map.remove(&cookie)
        };
        if let Some(mut entry) = entry {
            if let Some(tx) = entry.cancel_tx.take() {
                let _ = tx.send(());
            }
        }
        let _ = self.ui_tx.send(UiCommand::CancelAuth { cookie }).await;
        Ok(())
    }
}

fn lookup_username(uid: u32) -> Option<String> {
    let mut pwd: libc::passwd = unsafe { mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut res: *mut libc::passwd = ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            uid as libc::uid_t,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut res,
        )
    };
    if rc != 0 || res.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(pwd.pw_name) }
        .to_str()
        .ok()
        .map(ToString::to_string)
}

fn resolve_preferred_identity(
    identities: &[(String, HashMap<String, OwnedValue>)],
) -> Option<String> {
    let current_uid = unsafe { libc::getuid() };
    let mut first_user: Option<String> = None;

    for (kind, props) in identities {
        if kind != "unix-user" {
            continue;
        }
        let Some(uid) = props.get("uid").and_then(|v| u32::try_from(v).ok()) else {
            continue;
        };
        if let Some(name) = lookup_username(uid) {
            if uid == current_uid {
                return Some(name);
            }
            if first_user.is_none() {
                first_user = Some(name);
            }
        }
    }

    first_user
}

async fn resolve_session_id(conn: &Connection) -> Result<String, String> {
    if let Ok(id) = std::env::var("XDG_SESSION_ID") {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    // Fallback: query systemd-logind for the current user's graphical display session.
    let uid = unsafe { libc::getuid() };
    let manager = Proxy::new(
        conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await
    .map_err(|e| format!("failed to connect to login1 manager: {e}"))?;

    let user_path: zbus::zvariant::OwnedObjectPath = manager
        .call("GetUser", &(uid,))
        .await
        .map_err(|e| format!("login1 GetUser({uid}) failed: {e}"))?;

    let user_proxy = Proxy::new(
        conn,
        "org.freedesktop.login1",
        user_path,
        "org.freedesktop.login1.User",
    )
    .await
    .map_err(|e| format!("failed to connect to login1 user proxy: {e}"))?;

    let (session_id, _path): (String, zbus::zvariant::OwnedObjectPath) = user_proxy
        .get_property("Display")
        .await
        .map_err(|e| format!("login1 User.Display property lookup failed: {e}"))?;

    if session_id.is_empty() {
        return Err("no active login1 Display session found".to_string());
    }
    Ok(session_id)
}

fn current_locale() -> String {
    std::env::var("LC_MESSAGES")
        .or_else(|_| std::env::var("LC_ALL"))
        .or_else(|_| std::env::var("LANG"))
        .unwrap_or_else(|_| "en_US.UTF-8".to_string())
}

pub async fn run_polkit_service(
    ui_tx: async_channel::Sender<UiCommand>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<(), String> {
    let conn = Connection::system()
        .await
        .map_err(|e| format!("failed to connect to system D-Bus: {e}"))?;

    let iface = PolkitAgentIface {
        ui_tx,
        pending: Arc::new(Mutex::new(HashMap::new())),
    };

    conn.object_server()
        .at(AGENT_OBJECT_PATH, iface)
        .await
        .map_err(|e| format!("failed to export {AGENT_OBJECT_PATH}: {e}"))?;

    let session_id = resolve_session_id(&conn).await?;
    let locale = current_locale();

    let authority = Proxy::new(
        &conn,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
    )
    .await
    .map_err(|e| format!("failed to create Polkit Authority proxy: {e}"))?;

    let mut subject_details: HashMap<&str, Value<'_>> = HashMap::new();
    subject_details.insert("session-id", Value::from(session_id.as_str()));
    let subject = ("unix-session", subject_details);

    authority
        .call::<_, _, ()>(
            "RegisterAuthenticationAgent",
            &(&subject, locale.as_str(), AGENT_OBJECT_PATH),
        )
        .await
        .map_err(|e| format!("RegisterAuthenticationAgent failed (is another polkit agent running?): {e}"))?;

    eprintln!(
        "rootgate-agent: registered Polkit authentication agent for session '{session_id}' at {AGENT_OBJECT_PATH}"
    );

    let _ = (&mut shutdown_rx).await;

    let _ = authority
        .call::<_, _, ()>(
            "UnregisterAuthenticationAgent",
            &(&subject, AGENT_OBJECT_PATH),
        )
        .await;

    Ok(())
}
