// STATUS: PLATIN VGT SUPREME
//! Deterministic build gate for VgtShield.sys.
//!
//! This crate is a design source tree: the WDK is required to compile it, and
//! the windows-drivers-rs integration is intentionally not enabled (repository
//! dependency policy). A plain `cargo build` must therefore fail with a precise,
//! machine-readable BLOCKED report instead of producing a misleading artifact.
//!
//! The gate never reports success it cannot prove: if it cannot prove that all
//! prerequisites are present it exits non-zero.

use std::path::{Path, PathBuf};

/// Kernel header ABI this design targets (Windows SDK/WDK 10.0.26100.0).
const REQUIRED_KIT_VERSION: &str = "10.0.26100.0";

fn main() {
    println!("cargo:rerun-if-env-changed=WDKContentRoot");

    let mut missing: Vec<String> = Vec::new();

    match detect_wdk_root() {
        Some(root) => {
            let include = root.join("Include").join(REQUIRED_KIT_VERSION).join("km");
            let lib = root.join("Lib").join(REQUIRED_KIT_VERSION).join("km");
            if !include.is_dir() {
                missing.push(format!("WDK kernel headers missing: {}", include.display()));
            }
            if !lib.is_dir() {
                missing.push(format!("WDK kernel libraries missing: {}", lib.display()));
            }
        }
        None => missing.push(
            "WDK not installed (WDKContentRoot unset and no Windows Kits WDK detected)".to_string(),
        ),
    }

    // Unconditional honesty gate: the FFI skeleton has no WDK integration yet.
    missing.push(
        "windows-drivers-rs integration (wdk / wdk-sys / wdk-build) is not enabled: \
         repository dependency policy requires an approved, reviewed, vendored copy"
            .to_string(),
    );

    eprintln!("================================================================");
    eprintln!(" VGTSHIELD BUILD GATE: BLOCKED (no artifact produced)");
    eprintln!("================================================================");
    for item in &missing {
        eprintln!(" - {item}");
    }
    eprintln!(" See docs/KERNEL-VGTSHIELD-DESIGN.md for the activation checklist");
    eprintln!(" and build/VgtBuildKernel.ps1 for the preflight report.");
    eprintln!("================================================================");
    std::process::exit(1);
}

fn detect_wdk_root() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("WDKContentRoot") {
        let path = PathBuf::from(explicit.trim());
        if path.is_dir() {
            return Some(path);
        }
    }
    let program_files_x86 = std::env::var("ProgramFiles(x86)").ok()?;
    let kits = Path::new(&program_files_x86)
        .join("Windows Kits")
        .join("10");
    if kits.is_dir() {
        return Some(kits);
    }
    None
}
