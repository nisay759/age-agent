//! Test fixture: `type_on_console <lines> <program> [args...]` types `lines` into its own
//! console and runs the program there, exiting with its status. Used by the Windows
//! integration tests, which start it with a console of its own that has no window.

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::{INPUT_RECORD, KEY_EVENT, WriteConsoleInputW};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let [lines, program, rest @ ..] = args.as_slice() else {
        return Err(std::io::Error::other("usage: type_on_console <lines> <program> [args...]"));
    };
    let mut keys = Vec::new();
    for unit in lines.lines().flat_map(|l| l.encode_utf16().chain([u16::from(b'\r')])) {
        for down in [1, 0] {
            let mut r = INPUT_RECORD { EventType: KEY_EVENT as u16, ..Default::default() };
            r.Event.KeyEvent.bKeyDown = down;
            r.Event.KeyEvent.wRepeatCount = 1;
            r.Event.KeyEvent.uChar.UnicodeChar = unit;
            keys.push(r);
        }
    }
    let console = std::fs::File::options().read(true).write(true).open("CONIN$")?;
    let mut written = 0;
    // SAFETY: a valid console handle, and a pointer to `keys.len()` initialized records.
    let ok = unsafe { WriteConsoleInputW(console.as_raw_handle(), keys.as_ptr(), keys.len() as u32, &mut written) };
    if ok == 0 || written as usize != keys.len() {
        return Err(std::io::Error::last_os_error());
    }
    let status = std::process::Command::new(program).args(rest).status()?;
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(not(windows))]
fn main() {}
