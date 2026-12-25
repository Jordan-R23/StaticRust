use std::path::Path;

#[test]
fn inspect_takes_a_byte_buffer() {
    let err = pe_inspector::inspect(
        b"MZ",
        &pe_inspector::InspectOptions {
            display_name: "memory.bin".to_string(),
            strings: true,
            iocs: true,
            max_strings: None,
        },
    )
    .expect_err("two bytes are not a PE image");

    assert!(err.to_string().contains("truncated PE"));
}

#[test]
fn library_source_does_not_spawn_processes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rust(&root, &mut files);
    assert!(!files.is_empty());

    let forbidden = ["std::process::Command", "process::Command", "Command::new"];
    for path in files {
        let source = std::fs::read_to_string(&path).expect("read source");
        for needle in forbidden {
            assert!(
                !source.contains(needle),
                "{} contains `{needle}`",
                path.display()
            );
        }
    }
}

fn collect_rust(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rust(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}
