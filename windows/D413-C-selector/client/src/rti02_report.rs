//! Local diagnostic integration. No game memory access or authorization decisions.
use std::{io::{self, Write}, path::Path};
use crate::rti02_core::evidence::{Evidence, receive};

pub fn record(root: &Path, steam: bool, generation: u64, out: &mut impl Write) -> io::Result<()> {
    let reference = if !steam { "UNSUPPORTED_PROFILE".to_owned() } else {
        match crate::rti02_reference::verify_dir(&root.join("rti02-reference")) {
            Ok(()) => "SIGNED_DISK_CATALOG_VERIFIED".to_owned(),
            Err(e) => format!("UNAVAILABLE {:?} {}", e.kind(), e.to_string().escape_debug()),
        }
    };
    let bytes = Evidence::game_unavailable(generation).encode()
        .ok_or_else(|| io::Error::other("invalid local evidence"))?;
    let evidence = receive(&bytes, generation)
        .ok_or_else(|| io::Error::other("invalid local evidence roundtrip"))?;
    writeln!(out, "# RTI02 REFERENCE generation={generation} {reference}")?;
    writeln!(out, "# RTI02 GAME_RUNTIME generation={generation} {:?} expected={} matched={} ; local diagnostic only", evidence.status, evidence.expected, evidence.matched)?;
    out.flush()?;
    println!("RTI02 REFERENCE generation={generation} {reference}; GAME_RUNTIME=UNAVAILABLE");
    Ok(())
}
