//! The vendored, patched `fn-dsa-sign` (`vendor/fn-dsa-sign`) must match its
//! `PATCH.md`: every file hashes to the table, no file is added or missing,
//! and reversing the documented diff turns each patched file back into its
//! upstream hash. Any change to the vendored sources therefore has to update
//! the documented diff. Skipped when the directory is absent (a crates.io
//! package of this crate).

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn vendor_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/fn-dsa-sign")
}

/// Every file below `dir` as a `/`-separated relative path, except `PATCH.md`
/// and the crate's own `target/` (left by running its tests in place).
fn files(dir: &Path, base: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("read vendored directory") {
        let path = entry.expect("directory entry").path();
        if path == base.join("target") {
            continue;
        }
        if path.is_dir() {
            files(&path, base, out);
            continue;
        }
        let relative = path.strip_prefix(base).expect("inside vendor dir");
        let relative = relative.to_string_lossy().replace('\\', "/");
        if relative != "PATCH.md" {
            out.push(relative);
        }
    }
}

/// `path -> (sha256 now, sha256 upstream or "added")` from the ```sha256 block.
fn documented(patch_md: &str) -> BTreeMap<String, (String, String)> {
    let block = patch_md
        .split("```sha256\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("PATCH.md has a ```sha256 block");
    block
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(fields.len(), 3, "malformed hash line: {line}");
            (
                fields[2].to_string(),
                (fields[0].to_string(), fields[1].to_string()),
            )
        })
        .collect()
}

/// `path -> hunks` of the ```diff block; each hunk is its `+start` (1-based)
/// and its lines, still prefixed with ' ', '-' or '+'.
fn documented_diff(patch_md: &str) -> BTreeMap<String, Vec<(usize, Vec<String>)>> {
    let block = patch_md
        .split("```diff\n")
        .nth(1)
        .and_then(|rest| rest.split("\n```").next())
        .expect("PATCH.md has a ```diff block");
    let mut files: BTreeMap<String, Vec<(usize, Vec<String>)>> = BTreeMap::new();
    let mut current = None;
    for line in block.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            current = Some(path.to_string());
            files.entry(path.to_string()).or_default();
        } else if line.starts_with("diff ") || line.starts_with("--- ") {
            continue;
        } else if let Some(header) = line.strip_prefix("@@ -") {
            let new_side = header.split(" +").nth(1).expect("hunk header");
            let start = new_side.split([',', ' ']).next().expect("hunk start");
            let hunk = (start.parse().expect("hunk start number"), Vec::new());
            files
                .get_mut(current.as_ref().expect("file header"))
                .expect("file")
                .push(hunk);
        } else if let Some(path) = &current {
            let hunks = files.get_mut(path).expect("file");
            hunks.last_mut().expect("hunk").1.push(line.to_string());
        }
    }
    files
}

/// `content` with the hunks undone (applied in reverse, last hunk first).
fn reverse_apply(content: &str, hunks: &[(usize, Vec<String>)]) -> String {
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    for (start, hunk) in hunks.iter().rev() {
        let new: Vec<&str> = hunk
            .iter()
            .filter(|l| !l.starts_with('-'))
            .map(|l| &l[1..])
            .collect();
        let old: Vec<String> = hunk
            .iter()
            .filter(|l| !l.starts_with('+'))
            .map(|l| l[1..].to_string())
            .collect();
        let at = start - 1;
        let found: Vec<&str> = lines[at..at + new.len()]
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            found, new,
            "hunk at +{start} does not match the vendored file"
        );
        lines.splice(at..at + new.len(), old);
    }
    let mut out = lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    out
}

#[test]
fn vendored_fn_dsa_sign_matches_patch_md() {
    let dir = vendor_dir();
    if !dir.exists() {
        eprintln!("skipping: {} not present", dir.display());
        return;
    }
    let patch_md = fs::read_to_string(dir.join("PATCH.md")).expect("PATCH.md");
    let table = documented(&patch_md);
    let diff = documented_diff(&patch_md);
    let mut present = Vec::new();
    files(&dir, &dir, &mut present);
    present.sort();
    let listed: Vec<String> = table.keys().cloned().collect();
    assert_eq!(
        present, listed,
        "vendored files differ from PATCH.md's table"
    );

    let mut patched = Vec::new();
    for (path, (now, upstream)) in &table {
        let bytes = fs::read(dir.join(path)).expect("vendored file");
        assert_eq!(&hex::encode(Sha256::digest(&bytes)), now, "{path} changed");
        if now != upstream {
            patched.push(path.as_str());
        }
    }
    // Only these differ from the crates.io package; anything else is a new patch.
    assert_eq!(patched, ["LICENSE", "src/lib.rs", "src/sign_avx2.rs"]);

    // The diff covers exactly the patched sources (LICENSE is added whole)
    // and reverses each of them to its upstream hash.
    let diffed: Vec<&str> = diff.keys().map(String::as_str).collect();
    assert_eq!(diffed, ["src/lib.rs", "src/sign_avx2.rs"]);
    for (path, hunks) in &diff {
        let content = fs::read_to_string(dir.join(path)).expect("patched file");
        let upstream = reverse_apply(&content, hunks);
        let hash = hex::encode(Sha256::digest(upstream.as_bytes()));
        assert_eq!(
            hash, table[path].1,
            "{path}: reversed patch != upstream hash"
        );
    }
}
