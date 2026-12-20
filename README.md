# PathShim

PathShim is a lightweight Windows `PATH` consolidator and shim manager written in Rust.

Windows environment variables support up to 32,767 characters in memory, but `setx`, legacy installers, and the standard System Properties dialog truncate or corrupt `PATH` around 1,024–2,047 characters. PathShim moves CLI directories out of System and User `PATH` into a single shims directory backed by NTFS hard links, while leaving OS core directories and runtime DLL directories untouched.

## Architecture

PathShim is split into five small workspace crates to keep idle memory and attack surface minimal:

- `pathshim-core` — Registry access (`REG_EXPAND_SZ`), quote-aware `PATH` scanner and classifier, PE subsystem detector, manifest/index management, snapshot writer, and transactional merge/restore operations.
- `pathshim-shim` — Zero-dependency console (`pathshim-shim-console.exe`) and GUI (`pathshim-shim-gui.exe`) shim launchers. Every managed command in `%LOCALAPPDATA%\PathShim\shims` is an NTFS hard link to one of these two binaries, avoiding disk duplication and avoiding flashing console windows when launching GUI executables. Supports `.exe`, `.com`, `.cmd`, `.bat`, and `.ps1`.
- `pathshim-elevate` — Minimal UAC-elevated helper invoked only when modifying `HKLM` System `PATH`. Authenticates the payload against a SHA-256 digest frozen in the UAC command line, rejects reparse points, and verifies `System32` remains present before writing.
- `pathshim-tray` — Pure Win32 system tray icon and directory watcher (`FindFirstChangeNotificationW` + `WaitForMultipleObjects`, zero polling, ~1.5 MB private memory).
- `pathshim-ui` — Native desktop interface built with `iced` using the CPU-only `tiny-skia` renderer (no GPU context). Exits completely when closed.

## Building

Requires Rust 1.92+ on Windows (`x86_64-pc-windows-msvc`):

```powershell
cargo build --release --workspace
```

All five binaries are produced in `target\release\`:

- `pathshim-ui.exe`
- `pathshim-tray.exe`
- `pathshim-elevate.exe`
- `pathshim-shim-console.exe`
- `pathshim-shim-gui.exe`

## Usage

1. Place all five binaries in the same folder (for example `C:\Tools\PathShim\`) and launch `pathshim-ui.exe`.
2. In **PATH Scanner**, review the automatically classified entries. OS directories, DLL-only directories (such as CUDA or PhysX), and unreadable or unresolved `%VAR%` entries are locked by default.
3. Click **Merge Selected** or **Merge All Safe**. Editing User `PATH` requires no elevation; editing System `PATH` prompts once via UAC.
4. Open a new terminal window to pick up the updated `PATH` (already-open terminals retain their previous environment block).
5. Optionally click the **Tray Offline** pill in the title bar to start `pathshim-tray.exe` for automatic shim syncing when new tools are installed into managed folders.

## Safety and Recovery

Before every `PATH` modification, PathShim writes:

1. An integrity-checked JSON snapshot under `%USERPROFILE%\.pathshim-recovery\snapshots\`.
2. A standalone `%USERPROFILE%\.pathshim-recovery\EMERGENCY_RESTORE.ps1` script (UTF-8 BOM, Base64-encoded values) that writes `HKCU` and `HKLM` directly via `[Microsoft.Win32.Registry]` (`ExpandString`) without `setx` truncation.

Because backups live outside `%LOCALAPPDATA%\PathShim`, uninstalling or deleting the application leaves full recovery history intact. Shims also run independently of both `pathshim-ui.exe` and `pathshim-tray.exe`.

### Uninstalling

1. Open **Managed Shims → Sources** and click **Unmerge All** (restores all originally merged directories to System/User `PATH` and removes the shims directory from User `PATH`).
2. Exit `pathshim-tray.exe` from the system tray (and uncheck **Start with Windows** if enabled).
3. Delete the folder containing the five binaries and `%LOCALAPPDATA%\PathShim`.

## Known Limitations

- **Unsigned binaries:** Prebuilt or locally built binaries are not Authenticode-signed, so Windows SmartScreen or Defender may show an initial prompt.
- **Tools inspecting `where <cmd>`:** Some IDEs or SDK wrappers locate sibling libraries relative to the path returned by `where` instead of the spawned process image. If a toolchain behaves unexpectedly under a shim, use **Unmerge to PATH** on that source.
- **GUI shims:** `pathshim-shim-gui.exe` hands off GUI executables without blocking, which is ideal for launching apps from a terminal but means `git core.editor` / `start /wait` will not wait on a shimmed GUI editor.
- **Snapshot restore:** Restoring a snapshot rolls back registry `PATH` values; managed sources in `manifest.json` remain until removed or unmerged.

## Testing

```powershell
cargo test --workspace
```

Tests run exclusively against isolated temporary directories and do not modify the host registry.

## License

MIT — see [LICENSE](LICENSE).
