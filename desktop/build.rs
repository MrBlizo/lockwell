use std::path::{Path, PathBuf};

/// Embeds the browser extension (../extension) into the app, so Lockwell can
/// set it up for browsers and keep it up to date (src/extension.rs).
fn embed_extension() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("extension");
    println!("cargo:rerun-if-changed={}", root.display());
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            let p = e.path();
            println!("cargo:rerun-if-changed={}", p.display());
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(&root, &mut files);
    files.sort();
    let mut code = String::from("pub static FILES: &[(&str, &[u8])] = &[\n");
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if rel.starts_with('.') || rel.ends_with(".md") {
            continue;
        }
        code.push_str(&format!("    ({rel:?}, include_bytes!({:?})),\n", f.display().to_string()));
    }
    code.push_str("];\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("extension_files.rs");
    std::fs::write(out, code).unwrap();
}

fn main() {
    embed_extension();
    tauri_build::build()
}
