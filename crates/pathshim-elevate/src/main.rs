#![windows_subsystem = "windows"]

use std::env;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::ExitCode;

use pathshim_core::ops::ElevationRequest;
use pathshim_core::registry::{
    contains_system32, fnv1a_hex, read_system_path, sha256_hex, write_system_path_direct,
};

const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const MAX_OP_FILE_BYTES: u64 = 64 * 1024;
const MAX_ENV_UTF16_LEN: usize = 32_766;

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn execute() -> Result<(), u8> {
    let op_path = env::args_os().nth(1).map(PathBuf::from).ok_or(2u8)?;
    let expected_sha256 = env::args().nth(2).ok_or(2u8)?;
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(2);
    }

    // Open with FILE_FLAG_OPEN_REPARSE_POINT so symlinks/junctions are rejected.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&op_path)
        .map_err(|_| 3u8)?;
    let meta = file.metadata().map_err(|_| 3u8)?;
    if !meta.is_file()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || meta.len() > MAX_OP_FILE_BYTES
    {
        return Err(3);
    }

    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_OP_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| 3u8)?;
    if raw.len() as u64 > MAX_OP_FILE_BYTES {
        return Err(3);
    }

    // Authenticate payload against the digest frozen into the UAC command line.
    if !sha256_hex(&raw).eq_ignore_ascii_case(&expected_sha256) {
        return Err(9);
    }

    let req: ElevationRequest = serde_json::from_slice(&raw).map_err(|_| 4u8)?;

    if req.new_system_path.contains(['\0', '\r', '\n'])
        || req.new_system_path.encode_utf16().count() > MAX_ENV_UTF16_LEN
    {
        return Err(10);
    }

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
