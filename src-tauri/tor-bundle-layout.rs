use std::{ffi::OsStr, path::{Component, Path}};

pub const TRANSPORT_DIR: &str = "pluggable_transports";

pub fn unused_runtime_payload(path: &Path) -> bool {
    let mut components = path.components();
    match components.next() {
        Some(Component::Normal(root)) if matches!(root.to_str(), Some("data" | "debug")) => true,
        Some(Component::Normal(root)) if root == OsStr::new("tor") => {
            match (components.next(), components.next(), components.next()) {
                (Some(Component::Normal(name)), None, None) => name == "tor-gencert.exe",
                (Some(Component::Normal(dir)), Some(Component::Normal(name)), None)
                    if dir == TRANSPORT_DIR =>
                {
                    matches!(name.to_str(), Some(
                        "README.CONJURE.md" | "conjure-client" | "conjure-client.exe" | "pt_config.json"
                    ))
                }
                _ => false,
            }
        }
        _ => false,
    }
}
