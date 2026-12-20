use std::env;
use std::ffi::{OsString, c_void};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null;

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0000_0800;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

unsafe extern "system" {
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
    fn CreateJobObjectW(security_attributes: *const c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        job: *mut c_void,
        info_class: u32,
        info: *const c_void,
        info_len: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

unsafe extern "system" fn ignore_ctrl_c(ctrl_type: u32) -> i32 {
    // Only defer Ctrl+C / Ctrl+Break to the child; let close/logoff/shutdown proceed normally.
    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
        1
    } else {
        0
    }
}

struct ChildJob(*mut c_void);

impl ChildJob {
    fn create() -> Option<Self> {
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return None;
            }
            let this = Self(job);
            if !this.set_flags(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK) {
                return None;
            }
            Some(this)
        }
    }

    fn set_flags(&self, flags: u32) -> bool {
        unsafe {
            let mut info: JobObjectExtendedLimitInformation = zeroed();
            info.basic_limit_information.limit_flags = flags;
            SetInformationJobObject(
                self.0,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                size_of::<JobObjectExtendedLimitInformation>() as u32,
            ) != 0
        }
    }

    fn assign(&self, process_handle: *mut c_void) {
        unsafe {
            let _ = AssignProcessToJobObject(self.0, process_handle);
        }
    }

    /// Disarms `KILL_ON_JOB_CLOSE` after normal child exit so detached daemons
    /// or GUI windows spawned by wrappers (e.g. `code.cmd`, `adb start-server`)
    /// stay alive while abnormal shim termination still cleans up the child.
    fn disarm(&self) {
        let _ = self.set_flags(JOB_OBJECT_LIMIT_BREAKAWAY_OK);
    }
}

impl Drop for ChildJob {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Exe,
    Cmd,
    Ps1,
}

pub fn run(is_console: bool) -> ! {
    if is_console {
        unsafe {
            SetConsoleCtrlHandler(Some(ignore_ctrl_c), 1);
        }
    }

    let Ok(current_exe) = env::current_exe() else {
        std::process::exit(1);
    };
    let Some(shims_dir) = current_exe.parent() else {
        std::process::exit(1);
    };
    let Some(stem) = current_exe.file_stem().and_then(|s| s.to_str()) else {
        std::process::exit(1);
    };

    let cmd_key = stem.to_ascii_lowercase();
    let index_path = shims_dir.join(".index");
    let Some((kind, target)) = lookup_target(&index_path, &cmd_key) else {
        if is_console {
            eprintln!("pathshim: no target registered for `{stem}`");
        }
        std::process::exit(127);
    };

    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match spawn_target(kind, &target, &args, is_console) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            if is_console {
                eprintln!("pathshim: failed to launch `{}`: {err}", target.display());
            }
            std::process::exit(126);
        }
    }
}

fn lookup_target(index_path: &Path, cmd_lower: &str) -> Option<(Kind, PathBuf)> {
    let file = File::open(index_path).ok()?;
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let line = line.strip_prefix('\u{feff}').unwrap_or(&line);
        let mut parts = line.splitn(3, '\t');
        let name = parts.next()?;
        if name != cmd_lower {
            continue;
        }
        let kind_str = parts.next()?;
        let target_str = parts.next()?;
        let kind = match kind_str {
            "exe" => Kind::Exe,
            "cmd" => Kind::Cmd,
            "ps1" => Kind::Ps1,
            _ => return None,
        };
        return Some((kind, PathBuf::from(target_str)));
    }
    None
}

fn spawn_target(kind: Kind, target: &Path, args: &[OsString], is_console: bool) -> io::Result<i32> {
    let mut cmd = match kind {
        Kind::Exe => {
            let mut c = Command::new(target);
            c.args(args);
            c
        }
        Kind::Cmd => {
            let comspec = resolve_cmd_exe();
            let invocation = build_cmd_invocation(target, args)?;
            let mut c = Command::new(comspec);
            c.arg("/d").arg("/c");
            c.raw_arg(invocation);
            c
        }
        Kind::Ps1 => {
            let shell = resolve_powershell_exe();
            let mut c = Command::new(shell);
            c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]);
            c.arg(target);
            c.args(args);
            c
        }
    };

    if is_console {
        let job = ChildJob::create();
        let mut child = cmd.spawn()?;
        if let Some(ref job) = job {
            job.assign(child.as_raw_handle());
        }
        let status = child.wait()?;
        if let Some(ref job) = job {
            job.disarm();
        }
        Ok(status.code().unwrap_or(1))
    } else {
        // GUI shims hand off immediately without blocking the launcher process.
        cmd.spawn()?;
        Ok(0)
    }
}

fn build_cmd_invocation(target: &Path, args: &[OsString]) -> io::Result<String> {
    let target_str = target.to_string_lossy();
    if target_str.contains(['\r', '\n', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path contains control characters",
        ));
    }

    let mut raw = String::new();
    raw.push('"');
    raw.push('"');
    raw.push_str(&target_str);
    raw.push('"');

    for arg in args {
        let s = arg.to_string_lossy();
        if s.contains(['\r', '\n', '\0']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch argument contains newline or NUL character",
            ));
        }
        raw.push(' ');
        append_cmd_arg(&mut raw, &s);
    }

    raw.push('"');
    Ok(raw)
}

fn append_cmd_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty()
        || arg.contains([
            ' ', '\t', '"', '&', '|', '<', '>', '^', '(', ')', '%', '!', ',', ';', '=',
        ]);
    if !needs_quotes {
        out.push_str(arg);
        return;
    }

    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

fn resolve_cmd_exe() -> PathBuf {
    if let Some(comspec) = env::var_os("ComSpec") {
        let p = PathBuf::from(comspec);
        if p.is_absolute() && p.is_file() {
            return p;
        }
    }
    system_root().join("System32").join("cmd.exe")
}

fn resolve_powershell_exe() -> PathBuf {
    if let Some(pwsh) = find_on_path("pwsh.exe") {
        return pwsh;
    }
    system_root()
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

fn system_root() -> PathBuf {
    env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn find_on_path(exe: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(exe);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_newline_injection_and_quotes_delimiters() {
        let target = Path::new(r"C:\Tools\demo.cmd");
        assert!(build_cmd_invocation(target, &[OsString::from("ok\ncalc.exe")]).is_err());

        let cmd = build_cmd_invocation(
            target,
            &[
                OsString::from("--opt=val"),
                OsString::from(r"C:\My Dir\"),
                OsString::from("(foo)"),
            ],
        )
        .unwrap();
        assert!(cmd.contains(r#""--opt=val""#));
        assert!(cmd.contains(r#""C:\My Dir\\""#));
        assert!(cmd.contains(r#""(foo)""#));
    }
}
