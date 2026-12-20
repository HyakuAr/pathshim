#![windows_subsystem = "windows"]

use std::process::ExitCode;

fn main() -> ExitCode {
    pathshim_shim::run(false)
}
