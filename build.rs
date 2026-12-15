use sha2::{Digest, Sha256};

const EXPECTED_ICON_SHA256: &str =
    "1a2fcbd95a4fcc84259a43e04c23478020927104981014dd30607277b8fafe9c";

fn parse_remap_name_version(name_version: &str) -> Option<(&str, &str)> {
    let mut split = None;
    for (i, c) in name_version.char_indices() {
        if c == '-' {
            let rest = &name_version[i + 1..];
            if rest
                .chars()
                .next()
                .map(|d| d.is_ascii_digit())
                .unwrap_or(false)
            {
                split = Some(i);
            }
        }
    }
    split.map(|idx| (&name_version[..idx], &name_version[idx + 1..]))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn icon_hash_matches(bytes: &[u8], expected: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    hex_encode(&digest) == expected
}

fn check_remaps() {
    let config = std::fs::read_to_string(".cargo/config.toml").expect("read .cargo/config.toml");
    let lock = std::fs::read_to_string("Cargo.lock").expect("read Cargo.lock");
    for part in config.split('\'') {
        if !part.contains("index.crates.io-") || !part.contains('=') {
            continue;
        }
        let eq = part.rfind('=').expect("remap has =");
        let path = &part[..eq];
        let last_bs = path.rfind('\\').expect("remap has backslash");
        let name_version = &path[last_bs + 1..];
        let (name, version) =
            parse_remap_name_version(name_version).expect("parse name-version from remap");
        let name_entry = format!("name = \"{}\"", name);
        let version_entry = format!("version = \"{}\"", version);
        let mut found = false;
        for pkg in lock.split("[[package]]") {
            if pkg.contains(&name_entry) && pkg.contains(&version_entry) {
                found = true;
                break;
            }
        }
        if !found {
            panic!(
                "stale remap: {}-{} not in Cargo.lock; update .cargo/config.toml",
                name, version
            );
        }
    }
}

fn check_icon_hash() {
    let bytes = std::fs::read("priv/static/yESTcHK.ico").expect("read yESTcHK.ico");
    if !icon_hash_matches(&bytes, EXPECTED_ICON_SHA256) {
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest = hasher.finalize();
        let hash = hex_encode(&digest);
        panic!(
            "yESTcHK.ico sha256 mismatch: got {}, expected {}",
            hash, EXPECTED_ICON_SHA256
        );
    }
}

fn main() {
    check_remaps();
    if std::env::var("CARGO_CFG_TARGET_OS").expect("read CARGO_CFG_TARGET_OS") == "windows" {
        check_icon_hash();
        let mut res = winres::WindowsResource::new();
        res.set_icon("priv/static/yESTcHK.ico");
        res.compile().expect("compile Windows resources");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bytes_name_version() {
        assert_eq!(
            parse_remap_name_version("bytes-1.12.2"),
            Some(("bytes", "1.12.2"))
        );
    }

    #[test]
    fn parses_crossbeam_channel_name_version() {
        assert_eq!(
            parse_remap_name_version("crossbeam-channel-0.5.17"),
            Some(("crossbeam-channel", "0.5.17"))
        );
    }

    #[test]
    fn parses_windows_core_name_version() {
        assert_eq!(
            parse_remap_name_version("windows-core-0.62.2"),
            Some(("windows-core", "0.62.2"))
        );
    }

    #[test]
    fn parses_wry_name_version() {
        assert_eq!(
            parse_remap_name_version("wry-0.58.2"),
            Some(("wry", "0.58.2"))
        );
    }

    #[test]
    fn rejects_name_without_version() {
        assert_eq!(parse_remap_name_version("bytes"), None);
    }

    #[test]
    fn rejects_name_without_digit_after_hyphen() {
        assert_eq!(parse_remap_name_version("foo-bar"), None);
    }

    #[test]
    fn hex_encodes_bytes() {
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn hex_encodes_empty_input() {
        assert_eq!(hex_encode(&[]), "");
    }

    #[test]
    fn icon_hash_matches_empty_input() {
        assert!(icon_hash_matches(
            &[],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
    }

    #[test]
    fn icon_hash_rejects_wrong_expected() {
        assert!(!icon_hash_matches(
            &[],
            "0000000000000000000000000000000000000000000000000000000000000000"
        ));
    }
}
