use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by Cargo"));
    let ico_path = out_dir.join("pathshim.ico");
    let ico_bytes = build_multi_size_ico(&[16, 32, 48]);
    fs::write(&ico_path, ico_bytes).expect("write generated ico");

    let mut res = winresource::WindowsResource::new();
    res.set_icon(ico_path.to_str().expect("valid UTF-8 ico path"));
    res.set("ProductName", "PathShim");
    res.set("FileDescription", "PathShim — Windows PATH Shim Manager");
    res.compile().expect("compile Windows resources");
}

fn build_multi_size_ico(sizes: &[u32]) -> Vec<u8> {
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &size in sizes {
        images.push((size, build_bmp_dib(size)));
    }

    let count = images.len() as u16;
    let header_len = 6 + 16 * images.len();
    let mut out = Vec::new();
    // ICONDIR header
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = header_len as u32;
    for (size, data) in &images {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }

    for (_, data) in images {
        out.extend_from_slice(&data);
    }
    out
}

fn build_bmp_dib(size: u32) -> Vec<u8> {
    let w = size as usize;
    let h = size as usize;
    let mask_stride = w.div_ceil(32) * 4;
    let mut dib = Vec::with_capacity(40 + w * h * 4 + mask_stride * h);

    // BITMAPINFOHEADER (height is doubled to account for XOR + AND masks)
    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(size as i32).to_le_bytes());
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&((w * h * 4) as u32).to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    let half = (size as f32 - 1.0) * 0.5;
    let scale = size as f32 / 16.0;

    // DIB pixel rows are stored bottom-up.
    for y in (0..h).rev() {
        for x in 0..w {
            let dx = (x as f32 - half) / scale;
            let dy = (y as f32 - half) / scale;
            let in_hex = dx.abs() <= 6.2 && dy.abs() <= 6.8 && (dx.abs() * 0.58 + dy.abs()) <= 8.6;

            if !in_hex {
                dib.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }

            let (r, g, b) = if dy < -0.25 * dx.abs() {
                (96u8, 165u8, 250u8)
            } else if dx < 0.0 {
                (59u8, 130u8, 246u8)
            } else {
                (29u8, 78u8, 216u8)
            };
            dib.extend_from_slice(&[b, g, r, 255]);
        }
    }

    // AND mask (all 0s; alpha channel drives transparency on 32-bpp icons).
    dib.resize(dib.len() + mask_stride * h, 0);
    dib
}
