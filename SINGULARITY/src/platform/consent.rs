//! Trusted, opt-in Windows host channel. Never read credentials from request
//! fields, process environment, command line or redirected input here.
use crate::{authentication::SecretToken, memory::service::Error};
use std::sync::Mutex;

static ACTIVE: Mutex<()> = Mutex::new(());

pub(crate) struct Confirmed {
    pub owner: SecretToken,
    pub actor: Option<SecretToken>,
    pub display: Option<Display>,
}

pub(crate) struct Display(tokio::sync::oneshot::Sender<SecretToken>);
impl Display {
    pub fn send(self, token: SecretToken) -> Result<(), Error> {
        self.0.send(token).map_err(|_| Error::NotReady)
    }
}

// A host may be waiting for a human while the network request is cancelled.
// This worker owns neither a writer, nor a DB lease, nor a submitted operation.
pub(crate) fn confirm(
    message: String,
    bind: bool,
    deadline: std::time::Instant,
) -> Result<Confirmed, Error> {
    let _guard = ACTIVE.try_lock().map_err(|_| Error::WriterBusy)?;
    let ask = |who| {
        if std::time::Instant::now() >= deadline {
            return Err(Error::RequestTimeout);
        }
        native::prompt(who, &message)
    };
    let owner = ask("Owner")?;
    let (actor, display) = if bind {
        let actor = ask("Actor tujuan")?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            if let Ok(secret) = rx.blocking_recv() {
                native::show(secret, &message);
            }
        });
        (Some(actor), Some(Display(tx)))
    } else {
        (None, None)
    };
    Ok(Confirmed {
        owner,
        actor,
        display,
    })
}
#[cfg(not(windows))]
mod native {
    use super::*;
    pub(super) fn prompt(_: &str, _: &str) -> Result<SecretToken, Error> {
        Err(Error::Forbidden)
    }
    pub(super) fn show(_: SecretToken, _: &str) {}
}
#[cfg(windows)]
mod native {
    use super::*;
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Security::Credentials::*,
        UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_OK},
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }
    fn clear(buf: &mut [u16]) {
        for unit in buf {
            // SAFETY: each unit is a distinct writable word in our buffer.
            unsafe { std::ptr::write_volatile(unit, 0) };
        }
    }
    pub(super) fn prompt(who: &str, message: &str) -> Result<SecretToken, Error> {
        let caption = wide(&format!(
            "SINGULARITY | Token {who} untuk satu operasi lokal"
        ));
        let message = wide(message);
        if message.len() > CREDUI_MAX_MESSAGE_LENGTH as usize
            || message[..message.len() - 1].contains(&0)
        {
            return Err(Error::Forbidden);
        }
        let target = wide(&format!("SINGULARITY-{}", crate::config::new_uuid_v4()));
        let mut user = wide(who);
        user.resize(128, 0);
        let mut password = [0u16; 128];
        let mut save = 0;
        let info = CREDUI_INFOW {
            cbSize: std::mem::size_of::<CREDUI_INFOW>() as u32,
            hwndParent: null_mut(),
            pszMessageText: message.as_ptr(),
            pszCaptionText: caption.as_ptr(),
            hbmBanner: null_mut(),
        };
        // SAFETY: null-terminated UTF-16 inputs live throughout the synchronous
        // call. Capacities are UTF-16 units, with writable user and secret buffers.
        let result = unsafe {
            CredUIPromptForCredentialsW(
                &info,
                target.as_ptr(),
                std::ptr::null(),
                0,
                user.as_mut_ptr(),
                user.len() as u32,
                password.as_mut_ptr(),
                password.len() as u32,
                &mut save,
                CREDUI_FLAGS_GENERIC_CREDENTIALS
                    | CREDUI_FLAGS_DO_NOT_PERSIST
                    | CREDUI_FLAGS_ALWAYS_SHOW_UI
                    | CREDUI_FLAGS_KEEP_USERNAME
                    | CREDUI_FLAGS_EXCLUDE_CERTIFICATES,
            )
        };
        let token = if result == 0
            && save == 0
            && password[64] == 0
            && password[..64]
                .iter()
                .all(|v| *v < 128 && (*v as u8).is_ascii_hexdigit())
        {
            String::from_utf16(&password[..64])
                .ok()
                .and_then(|raw| SecretToken::from_raw(raw).ok())
        } else {
            None
        };
        clear(&mut password);
        token.ok_or(Error::Forbidden)
    }
    pub(super) fn show(token: SecretToken, label: &str) {
        let caption = wide("SINGULARITY | Token Client lokal sekali tampil");
        let mut text = wide(label);
        text.pop();
        text.extend("\n\n".encode_utf16());
        text.extend(token.expose_for_one_time_display().encode_utf16());
        text.push(0);
        // SAFETY: buffers are NUL terminated, not aliased and valid until return.
        unsafe {
            MessageBoxW(
                null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                MB_OK | MB_ICONWARNING,
            )
        };
        clear(&mut text);
    }
}
