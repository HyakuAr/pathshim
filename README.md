# PathShim

PathShim is a lightweight Windows `PATH` consolidator and shim manager written in Rust.

Windows environment variables support up to 32,767 characters in memory, but `setx`, legacy installers, and the standard System Properties dialog truncate or corrupt `PATH` around 1,024–2,047 characters. PathShim moves CLI directories out of System and User `PATH` into a single shims directory backed by NTFS hard links, while leaving OS core directories and runtime DLL directories untouched.

## Architecture

PathShim is split into five small workspace crates to keep idle memory and attack surface minimal:

- `pathshim-core` — Registry access (`REG_EXPAND_SZ`), `PATH` scanner and classifier, PE subsystem detector, manifest/index management, snapshot writer, and transactional merge/restore operations.
- `pathshim-shim` — Zero-dependency console (`pathshim-shim-console.exe`) and GUI (`pathshim-shim-gui.exe`) shim launchers. Every managed command in `<LOCALAPPDATA>\PathShim\shims` is an NTFS hard link to one of these two binaries, avoiding disk duplication and avoiding flashing console windows when launching GUI executables. Supports `.exe`, `.com`, `.cmd`, `.bat`, and `.ps1`.
- `pathshim-elevate` — Minimal UAC-elevated helper invoked only when modifying `HKLM` System `PATH`. Validates a pre-change hash and verifies `System32` remains present before writing.
- `pathshim-tray` — Pure Win32 system tray icon and directory watcher (`FindFirstChangeNotificationW` + `WaitForMultipleObjects`, zero polling).
- `pathshim-ui` — Native desktop interface built with `iced` using the CPU-only `tiny-skia` renderer (no GPU context). Exits completely when closed.

## Safety and Recovery

Before every `PATH` modification, PathShim writes:

1. An integrity-checked JSON snapshot under `%USERPROFILE%\.pathshim-recovery\snapshots\`.
2. A standalone `%USERPROFILE%\.pathshim-recovery\EMERGENCY_RESTORE.ps1` script that writes `HKCU` and `HKLM` directly via `[Microsoft.Win32.Registry]` (`ExpandString`) without `setx` truncation.

Because backups live outside `%LOCALAPPDATA%\PathShim`, uninstalling or deleting the application leaves full recovery history intact. Shims also run independently of both `pathshim-ui.exe` and `pathshim-tray.exe`.

## Building

Requires Rust 1.88+ on Windows (`x86_64-pc-windows-msvc`):

```powershell
cargo build --release --workspace
```

All binaries are produced in `target\release\`:

- `pathshim-ui.exe`
- `pathshim-tray.exe`
- `pathshim-elevate.exe`
- `pathshim-shim-console.exe`
- `pathshim-shim-gui.exe`

Keep these binaries in the same directory so the UI and shim manager can locate the runtime shims, UAC helper, and tray watcher.

## Testing

```powershell
cargo test --workspace
```

Tests run exclusively against isolated temporary directories and do not modify the host registry.

## License

MIT — see [LICENSE](LICENSE).
