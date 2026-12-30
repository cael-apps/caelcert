use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_SECRET_CLIPBOARD_BYTES: usize = 256 * 1024;

pub trait ClipboardBackend: Send + Sync {
    fn write_secret(&self, text: &str) -> Result<(), String>;
    fn read_text(&self) -> Result<Option<Zeroizing<String>>, String>;
    fn clear(&self) -> Result<(), String>;
}

#[derive(Default)]
struct GuardState {
    generation: u64,
    copied_hash: Option<Zeroizing<[u8; 32]>>,
}

#[derive(Clone)]
pub struct SecretClipboard {
    backend: Arc<dyn ClipboardBackend>,
    state: Arc<Mutex<GuardState>>,
}

impl SecretClipboard {
    pub fn new(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            state: Arc::new(Mutex::new(GuardState::default())),
        }
    }

    pub fn system() -> Self {
        Self::new(Arc::new(OsClipboard))
    }

    pub fn copy_with_auto_clear(&self, secret: &str, clear_after: Duration) -> Result<u64, String> {
        if secret.len() > MAX_SECRET_CLIPBOARD_BYTES {
            return Err("Secret exceeds clipboard size limit.".to_string());
        }
        self.backend.write_secret(secret)?;
        let digest = sha256_bytes(secret.as_bytes());
        let gen = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.generation = st.generation.wrapping_add(1).max(1);
            st.copied_hash = Some(digest);
            st.generation
        };

        let me = self.clone();
        let _ = std::thread::Builder::new()
            .name("caelcert-clip-clear".to_string())
            .spawn(move || {
                std::thread::sleep(clear_after);
                let _ = me.clear_if_matching(gen);
            });

        Ok(gen)
    }

    pub fn clear_if_matching(&self, expected_gen: u64) -> Result<bool, String> {
        let expected_hash = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.generation != expected_gen {
                return Ok(false);
            }
            match st.copied_hash.as_ref() {
                Some(h) => h.clone(),
                None => return Ok(false),
            }
        };

        let current = self.backend.read_text()?;
        let matches = match current {
            Some(ref text) => {
                let current_hash = sha256_bytes(text.as_bytes());
                bool::from(current_hash.ct_eq(expected_hash.as_ref()))
            }
            None => false,
        };

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.generation != expected_gen {
            return Ok(false);
        }
        st.copied_hash = None;
        if matches {
            self.backend.clear()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn clear_now_if_owned(&self) -> Result<bool, String> {
        let current_gen = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.copied_hash.is_none() {
                return Ok(false);
            }
            st.generation
        };
        self.clear_if_matching(current_gen)
    }
}

fn sha256_bytes(data: &[u8]) -> Zeroizing<[u8; 32]> {
    let digest = Sha256::digest(data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

struct OsClipboard;

#[cfg(target_os = "windows")]
impl ClipboardBackend for OsClipboard {
    fn write_secret(&self, text: &str) -> Result<(), String> {
        use cael_core::util::to_wide_null;
        use windows::core::w;
        use windows::Win32::Foundation::{GlobalFree, HANDLE, HWND};
        use windows::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW,
            SetClipboardData,
        };
        use windows::Win32::System::Memory::{
            GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
        };

        const CF_UNICODETEXT: u32 = 13;

        unsafe fn alloc_and_copy(bytes: &[u8]) -> Result<HANDLE, String> {
            let hmem =
                GlobalAlloc(GMEM_MOVEABLE, bytes.len()).map_err(|_| "Clipboard alloc failed.")?;
            let ptr = GlobalLock(hmem) as *mut u8;
            if ptr.is_null() {
                let _ = GlobalFree(Some(hmem));
                return Err("Clipboard lock failed.".to_string());
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            let _ = GlobalUnlock(hmem);
            Ok(HANDLE(hmem.0))
        }

        unsafe {
            OpenClipboard(Some(HWND::default()))
                .map_err(|_| "Could not open Windows clipboard.".to_string())?;
            let result = (|| -> Result<(), String> {
                EmptyClipboard().map_err(|_| "Could not empty clipboard.".to_string())?;

                let wide = to_wide_null(text);
                let byte_len = wide.len().saturating_mul(2);
                let bytes = std::slice::from_raw_parts(wide.as_ptr() as *const u8, byte_len);
                let h_text = alloc_and_copy(bytes)?;
                if SetClipboardData(CF_UNICODETEXT, Some(h_text)).is_err() {
                    return Err("Could not set clipboard text.".to_string());
                }

                // Exclude from clipboard history, cloud sync, and monitor processing.
                let zero_dword = 0u32.to_le_bytes();
                let fmt_monitor =
                    RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
                if fmt_monitor != 0 {
                    if let Ok(h) = alloc_and_copy(&zero_dword) {
                        let _ = SetClipboardData(fmt_monitor, Some(h));
                    }
                }
                let fmt_history = RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory"));
                if fmt_history != 0 {
                    if let Ok(h) = alloc_and_copy(&zero_dword) {
                        let _ = SetClipboardData(fmt_history, Some(h));
                    }
                }
                let fmt_cloud = RegisterClipboardFormatW(w!("CanUploadToCloudClipboard"));
                if fmt_cloud != 0 {
                    if let Ok(h) = alloc_and_copy(&zero_dword) {
                        let _ = SetClipboardData(fmt_cloud, Some(h));
                    }
                }
                Ok(())
            })();
            let _ = CloseClipboard();
            result
        }
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>, String> {
        use windows::Win32::Foundation::{HGLOBAL, HWND};
        use windows::Win32::System::DataExchange::{
            CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
        };
        use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

        const CF_UNICODETEXT: u32 = 13;

        unsafe {
            if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() {
                return Ok(None);
            }
            if OpenClipboard(Some(HWND::default())).is_err() {
                return Ok(None);
            }
            let out = (|| -> Option<Zeroizing<String>> {
                let handle = GetClipboardData(CF_UNICODETEXT).ok()?;
                let hglobal = HGLOBAL(handle.0);
                let byte_size = GlobalSize(hglobal);
                if byte_size == 0 || byte_size > MAX_SECRET_CLIPBOARD_BYTES * 4 {
                    return None;
                }
                let ptr = GlobalLock(hglobal) as *const u16;
                if ptr.is_null() {
                    return None;
                }
                let max_units = byte_size / 2;
                let slice = std::slice::from_raw_parts(ptr, max_units);
                let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let text = Zeroizing::new(String::from_utf16_lossy(&slice[..end]));
                let _ = GlobalUnlock(hglobal);
                Some(text)
            })();
            let _ = CloseClipboard();
            Ok(out)
        }
    }

    fn clear(&self) -> Result<(), String> {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard};

        unsafe {
            OpenClipboard(Some(HWND::default()))
                .map_err(|_| "Could not open Windows clipboard to clear secret.".to_string())?;
            let res = EmptyClipboard().map_err(|_| "Could not empty clipboard.".to_string());
            let _ = CloseClipboard();
            res
        }
    }
}

#[cfg(not(target_os = "windows"))]
impl ClipboardBackend for OsClipboard {
    fn write_secret(&self, text: &str) -> Result<(), String> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let candidates: &[(&str, &[&str])] = &[
            ("wl-copy", &["--sensitive"]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        for (bin, args) in candidates {
            let mut cmd = Command::new(bin);
            cael_core::util::scrub_child_env(&mut cmd);
            if let Ok(mut child) = cmd
                .args(*args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if let Ok(status) = child.wait() {
                    if status.success() {
                        return Ok(());
                    }
                }
            }
        }
        Err("No clipboard helper available (install wl-clipboard, xclip, or xsel).".to_string())
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>, String> {
        use std::io::Read;
        use std::process::{Command, Stdio};

        let candidates: &[(&str, &[&str])] = &[
            ("wl-paste", &["--no-newline"]),
            ("xclip", &["-selection", "clipboard", "-o"]),
            ("xsel", &["--clipboard", "--output"]),
        ];
        for (bin, args) in candidates {
            let mut cmd = Command::new(bin);
            cael_core::util::scrub_child_env(&mut cmd);
            if let Ok(mut child) = cmd
                .args(*args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                let mut buf = Zeroizing::new(Vec::new());
                if let Some(stdout) = child.stdout.take() {
                    let _ = stdout
                        .take((MAX_SECRET_CLIPBOARD_BYTES + 1) as u64)
                        .read_to_end(&mut buf);
                }
                if let Ok(status) = child.wait() {
                    if status.success() && buf.len() <= MAX_SECRET_CLIPBOARD_BYTES {
                        return Ok(Some(Zeroizing::new(
                            String::from_utf8_lossy(&buf).into_owned(),
                        )));
                    }
                }
            }
        }
        Ok(None)
    }

    fn clear(&self) -> Result<(), String> {
        use std::process::{Command, Stdio};

        let candidates: &[(&str, &[&str])] = &[
            ("wl-copy", &["--clear"]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--clear"]),
        ];
        for (bin, args) in candidates {
            let mut cmd = Command::new(bin);
            cael_core::util::scrub_child_env(&mut cmd);
            if let Ok(mut child) = cmd
                .args(*args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Ok(status) = child.wait() {
                    if status.success() {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }
}
