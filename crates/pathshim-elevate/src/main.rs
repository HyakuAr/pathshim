#![windows_subsystem = "windows"]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use pathshim_core::ops::ElevationRequest;
use pathshim_core::registry::{
    contains_system32, fnv1a_hex, read_system_path, write_system_path_direct,
};

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn execute() -> Result<(), u8> {
    let op_path = env::args_os().nth(1).map(PathBuf::from).ok_or(2u8)?;
    let raw = fs::read(&op_path).map_err(|_| 3u8)?;
    let req: ElevationRequest = serde_json::from_slice(&raw).map_err(|_| 4u8)?;

    if !contains_system32(&req.new_system_path) {
        return Err(5);
    }

    // Guard against concurrent System PATH modifications while UAC was pending.
    let current = read_system_path().map_err(|_| 6u8)?;
    if fnv1a_hex(current.as_bytes()) != req.expected_system_hash {
        return Err(7);
    }

    write_system_path_direct(&req.new_system_path).map_err(|_| 8u8)?;
    Ok(())
}
