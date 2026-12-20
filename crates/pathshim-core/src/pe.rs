use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// PE subsystem values defined by the Microsoft PE/COFF specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeSubsystem {
    WindowsGui,
    WindowsCui,
    Other(u16),
}

const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;
const IMAGE_SUBSYSTEM_WINDOWS_CUI: u16 = 3;
const PE32_MAGIC: u16 = 0x010B;
const PE32_PLUS_MAGIC: u16 = 0x020B;

/// Inspects a Windows PE image header to determine whether it targets the
/// console or GUI subsystem. Defaults to `WindowsCui` when the file cannot be
/// parsed as a valid PE image.
pub fn detect_subsystem(path: &Path) -> PeSubsystem {
    try_detect_subsystem(path).unwrap_or(PeSubsystem::WindowsCui)
}

fn try_detect_subsystem(path: &Path) -> Option<PeSubsystem> {
    let mut file = File::open(path).ok()?;
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }

    let pe_offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    file.seek(SeekFrom::Start(pe_offset)).ok()?;

    let mut pe_sig = [0u8; 4];
    file.read_exact(&mut pe_sig).ok()?;
    if &pe_sig != b"PE\0\0" {
        return None;
    }

    // Skip 20-byte COFF file header to reach the Optional Header.
    file.seek(SeekFrom::Current(20)).ok()?;

    let mut opt_header = [0u8; 70];
    file.read_exact(&mut opt_header).ok()?;
    let magic = u16::from_le_bytes([opt_header[0], opt_header[1]]);
    if magic != PE32_MAGIC && magic != PE32_PLUS_MAGIC {
        return None;
    }

    // Subsystem resides at offset 68 in both PE32 and PE32+ optional headers.
    let subsystem = u16::from_le_bytes([opt_header[68], opt_header[69]]);
    Some(match subsystem {
        IMAGE_SUBSYSTEM_WINDOWS_GUI => PeSubsystem::WindowsGui,
        IMAGE_SUBSYSTEM_WINDOWS_CUI => PeSubsystem::WindowsCui,
        other => PeSubsystem::Other(other),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_synthetic_pe(path: &Path, magic: u16, subsystem: u16) {
        let mut buf = vec![0u8; 256];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&64u32.to_le_bytes());
        buf[64..68].copy_from_slice(b"PE\0\0");
        let opt = 64 + 4 + 20;
        buf[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        buf[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());

        let mut f = File::create(path).unwrap();
        f.write_all(&buf).unwrap();
    }

    #[test]
    fn parses_pe32_plus_gui_and_console() {
        let dir = std::env::temp_dir().join(format!("pathshim_pe_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let gui = dir.join("gui.exe");
        write_synthetic_pe(&gui, PE32_PLUS_MAGIC, IMAGE_SUBSYSTEM_WINDOWS_GUI);
        assert_eq!(detect_subsystem(&gui), PeSubsystem::WindowsGui);

        let cui = dir.join("cui.exe");
        write_synthetic_pe(&cui, PE32_MAGIC, IMAGE_SUBSYSTEM_WINDOWS_CUI);
        assert_eq!(detect_subsystem(&cui), PeSubsystem::WindowsCui);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
