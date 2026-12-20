use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

unsafe extern "system" {
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

unsafe extern "system" fn ignore_ctrl_c(_ctrl_type: u32) -> i32 {
    // Allow the child process to handle Ctrl+C/Ctrl+Break and report its exit code.
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Exe,
    Cmd,
    Ps1,
}

pub fn run(is_console: bool) -> ExitCode {
    if is_console {
        unsafe {
            SetConsoleCtrlHandler(Some(ignore_ctrl_c), 1);
        }
    }

    let Ok(current_exe) = env::current_exe() else {
        return ExitCode::from(1);
    };
    let Some(shims_dir) = current_exe.parent() else {
        return ExitCode::from(1);
    };
    let Some(stem) = current_exe.file_stem().and_then(|s| s.to_str()) else {
        return ExitCode::from(1);
    };

    let cmd_key = stem.to_ascii_lowercase();
    let index_path = shims_dir.join(".index");
    let Some((kind, target)) = lookup_target(&index_path, &cmd_key) else {
        if is_console {
            eprintln!("pathshim: no target registered for `{stem}`");
        }
        return ExitCode::from(127);
    };

    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match spawn_target(kind, &target, &args, is_console) {
        Ok(code) => ExitCode::from((code & 0xFF) as u8),
        Err(err) => {
            if is_console {
                eprintln!("pathshim: failed to launch `{}`: {err}", target.display());
            }
            ExitCode::from(126)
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

fn spawn_target(
    kind: Kind,
    target: &Path,
    args: &[OsString],
    is_console: bool,
) -> std::io::Result<i32> {
    let mut cmd = match kind {
        Kind::Exe => {
            let mut c = Command::new(target);
            c.args(args);
            c
        }
        Kind::Cmd => {
            let comspec = env::var_os("ComSpec").unwrap_or_else(|| OsString::from("cmd.exe"));
            let mut c = Command::new(comspec);
            c.arg("/d").arg("/c");
            c.raw_arg(build_cmd_invocation(target, args));
            c
        }
        Kind::Ps1 => {
            let shell = if is_on_system_path("pwsh.exe") {
                "pwsh.exe"
            } else {
                "powershell.exe"
            };
            let mut c = Command::new(shell);
            c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]);
            c.arg(target);
            c.args(args);
            c
        }
    };

    if is_console {
        let status = cmd.status()?;
        Ok(status.code().unwrap_or(1))
    } else {
        // GUI shims hand off immediately without blocking the launcher process.
        cmd.spawn()?;
        Ok(0)
    }
}

fn build_cmd_invocation(target: &Path, args: &[OsString]) -> String {
    let mut raw = String::new();
    raw.push('"');
    raw.push('"');
    raw.push_str(&target.to_string_lossy());
    raw.push('"');
    for arg in args {
        raw.push(' ');
        let s = arg.to_string_lossy();
        if s.is_empty() || s.contains([' ', '\t', '"', '&', '|', '<', '>', '^']) {
            raw.push('"');
            raw.push_str(&s.replace('"', "\"\""));
            raw.push('"');
        } else {
            raw.push_str(&s);
        }
    }
    raw.push('"');
    raw
}

fn is_on_system_path(exe: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var).any(|dir| dir.join(exe).is_file())
}
