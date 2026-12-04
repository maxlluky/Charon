//! Preloaded (`LD_PRELOAD`) into programs Charon starts with a TLS key log.
//!
//! NSS, GnuTLS and BoringSSL write their TLS secrets to the file named in
//! `SSLKEYLOGFILE` by themselves. OpenSSL only hands them to a callback the
//! program installs. This library stands in for `SSL_new`: before each
//! connection it installs such a callback on the connection's context,
//! unless the program has one of its own, then calls the real `SSL_new`.

use std::{
    ffi::{CStr, c_char, c_void},
    fs::{File, OpenOptions},
    io::Write as _,
    mem,
    os::unix::fs::OpenOptionsExt as _,
    ptr,
    sync::{Mutex, OnceLock},
};

type Callback = unsafe extern "C" fn(ssl: *const c_void, line: *const c_char);
type SslNew = unsafe extern "C" fn(ctx: *mut c_void) -> *mut c_void;
type GetCallback = unsafe extern "C" fn(ctx: *const c_void) -> Option<Callback>;
type SetCallback = unsafe extern "C" fn(ctx: *mut c_void, callback: Option<Callback>);

/// The OpenSSL functions this library needs.
struct OpenSsl {
    new: SslNew,
    get_callback: GetCallback,
    set_callback: SetCallback,
}

static OPENSSL: OnceLock<Option<OpenSsl>> = OnceLock::new();
static KEY_LOG: OnceLock<Option<Mutex<File>>> = OnceLock::new();

/// # Safety
/// Called by the program in place of OpenSSL's `SSL_new`, with its contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_new(ctx: *mut c_void) -> *mut c_void {
    let Some(openssl) = OPENSSL.get_or_init(OpenSsl::find) else {
        return ptr::null_mut(); // as OpenSSL does when it fails
    };
    // SAFETY: `ctx` is an `SSL_CTX` from the program, as for the real function.
    unsafe {
        if !ctx.is_null() && key_log().is_some() && (openssl.get_callback)(ctx).is_none() {
            (openssl.set_callback)(ctx, Some(write_line));
        }
        (openssl.new)(ctx)
    }
}

impl OpenSsl {
    fn find() -> Option<Self> {
        // The library linked after this one; failing that, one the program
        // loaded privately with dlopen, as Python does.
        let handles = [
            libc::RTLD_NEXT,
            loaded(c"libssl.so.4"),
            loaded(c"libssl.so.3"),
        ];
        handles
            .into_iter()
            .filter(|handle| !handle.is_null())
            .find_map(|handle| {
                // SAFETY: the symbols are OpenSSL's functions of these types.
                unsafe {
                    Some(Self {
                        new: mem::transmute::<*mut c_void, SslNew>(symbol(handle, c"SSL_new")?),
                        get_callback: mem::transmute::<*mut c_void, GetCallback>(symbol(
                            handle,
                            c"SSL_CTX_get_keylog_callback",
                        )?),
                        set_callback: mem::transmute::<*mut c_void, SetCallback>(symbol(
                            handle,
                            c"SSL_CTX_set_keylog_callback",
                        )?),
                    })
                }
            })
    }
}

/// A library the process has already loaded, or null.
fn loaded(name: &CStr) -> *mut c_void {
    // SAFETY: RTLD_NOLOAD only looks the library up; nothing is loaded.
    unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_LAZY | libc::RTLD_NOLOAD) }
}

fn symbol(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
    // SAFETY: `handle` is RTLD_NEXT or a handle from dlopen.
    let address = unsafe { libc::dlsym(handle, name.as_ptr()) };
    (!address.is_null()).then_some(address)
}

fn key_log() -> Option<&'static Mutex<File>> {
    KEY_LOG
        .get_or_init(|| {
            let path = std::env::var_os("SSLKEYLOGFILE")?;
            let file = OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .open(path)
                .ok()?;
            Some(Mutex::new(file))
        })
        .as_ref()
}

/// OpenSSL's key log callback: one line per secret, without the newline.
unsafe extern "C" fn write_line(_ssl: *const c_void, line: *const c_char) {
    if line.is_null() {
        return;
    }
    // SAFETY: OpenSSL passes a NUL-terminated line.
    let line = unsafe { CStr::from_ptr(line) }.to_bytes();
    if let Some(Ok(mut file)) = key_log().map(Mutex::lock) {
        // One write per line: child processes append to the same file.
        let _ = file.write_all(&[line, b"\n"].concat());
    }
}
