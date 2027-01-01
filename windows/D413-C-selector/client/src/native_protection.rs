//! Local Worker hardening only. Never a game integrity verdict.
use std::{ffi::c_void, io, mem::size_of};

// PROCESS_MITIGATION_POLICY::ProcessDynamicCodePolicy = 2.
// PROCESS_MITIGATION_DYNAMIC_CODE_POLICY is a DWORD of flags.
const DYNAMIC_CODE: i32 = 2;
const PROHIBIT: u32 = 1;
const OPT_OUT_OR_DOWNGRADE: u32 = 2 | 4;
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn GetProcessMitigationPolicy(process: *mut c_void, policy: i32,
        buffer: *mut c_void, length: usize) -> i32;
    fn SetProcessMitigationPolicy(policy: i32, buffer: *const c_void,
        length: usize) -> i32;
}
fn query() -> io::Result<u32> {
    let mut flags = 0u32;
    let result = unsafe { GetProcessMitigationPolicy(GetCurrentProcess(),
        DYNAMIC_CODE, (&mut flags as *mut u32).cast(), size_of::<u32>()) };
    if result == 0 { return Err(io::Error::last_os_error()); }
    Ok(flags)
}
fn protected(flags: u32) -> bool {
    flags & PROHIBIT != 0 && flags & OPT_OUT_OR_DOWNGRADE == 0
}
pub fn enable() -> io::Result<()> {
    let before = query()?;
    println!("FG NATIVE ACG before=0x{before:08x}");
    if !protected(before) {
        // Preserve any existing policy bits except opt-out/downgrade allowances.
        let desired = (before | PROHIBIT) & !OPT_OUT_OR_DOWNGRADE;
        let result = unsafe { SetProcessMitigationPolicy(DYNAMIC_CODE,
            (&desired as *const u32).cast(), size_of::<u32>()) };
        if result == 0 { return Err(io::Error::last_os_error()); }
    }
    let after = query()?;
    println!("FG NATIVE ACG after=0x{after:08x}");
    if !protected(after) { return Err(io::Error::other("ACG policy not confirmed")); }
    println!("FG NATIVE ACG ACTIVE; local process only");
    Ok(())
}

// Windows PROCESS_MITIGATION_POLICY::ProcessImageLoadPolicy = 10.
// PROCESS_MITIGATION_IMAGE_LOAD_POLICY is a DWORD; bits 0 and 1
// restrict remote images and images with a low mandatory label.
const IMAGE_LOAD: i32 = 10;
const NO_REMOTE_IMAGES: u32 = 1;
const NO_LOW_LABEL_IMAGES: u32 = 2;
const IMAGE_REQUIRED: u32 = NO_REMOTE_IMAGES | NO_LOW_LABEL_IMAGES;

use windows_sys::Win32::System::Threading::ProcessExtensionPointDisablePolicy;
const BLOCK_LEGACY:u32=1;
fn extension_flags()->io::Result<u32>{
    let mut flags=0u32;
    let ok=unsafe{GetProcessMitigationPolicy(GetCurrentProcess(),ProcessExtensionPointDisablePolicy,
        (&raw mut flags).cast(),size_of::<u32>())};
    if ok==0{return Err(io::Error::last_os_error());}
    Ok(flags)
}
pub fn enable_extensions()->io::Result<()>{
    let flags=extension_flags()?;
    if flags & BLOCK_LEGACY==0 {
        let desired=flags|BLOCK_LEGACY;
        if unsafe{SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy,
            (&raw const desired).cast(),size_of::<u32>())}==0{return Err(io::Error::last_os_error());}
    }
    if extension_flags()? & BLOCK_LEGACY==0{return Err(io::Error::other("extension policy not confirmed"));}
    println!("FG A7 LEGACY EXTENSIONS BLOCKED; Worker only");
    Ok(())
}

// Never turn a missing initial observation into a claim of protection.
static CONFIRMED:std::sync::OnceLock<[bool;3]>=std::sync::OnceLock::new();
pub fn remember(active:[bool;3]) {let _=CONFIRMED.set(active);}
fn retained(initial:[bool;3],current:[bool;3])->bool{
    initial.into_iter().zip(current).all(|(was,now)|!was||now)
}
pub fn continuous()->bool{
    CONFIRMED.get().is_some_and(|initial|retained(*initial,[
        query().is_ok_and(protected),query_image().is_ok_and(image_protected),
        extension_flags().is_ok_and(|v|v & BLOCK_LEGACY!=0)]))
}

fn image_protected(flags: u32) -> bool {
    flags & IMAGE_REQUIRED == IMAGE_REQUIRED
}
fn image_desired(flags: u32) -> u32 { flags | IMAGE_REQUIRED }
fn query_image() -> io::Result<u32> {
    let mut flags = 0u32;
    let result = unsafe { GetProcessMitigationPolicy(GetCurrentProcess(),
        IMAGE_LOAD, (&mut flags as *mut u32).cast(), size_of::<u32>()) };
    if result == 0 { return Err(io::Error::last_os_error()); }
    Ok(flags)
}
pub fn enable_image_load() -> io::Result<()> {
    let before = query_image()?;
    println!("FG LAB10-A IMAGE_LOAD before=0x{before:08x}");
    if !image_protected(before) {
        let desired = image_desired(before);
        let result = unsafe { SetProcessMitigationPolicy(IMAGE_LOAD,
            (&desired as *const u32).cast(), size_of::<u32>()) };
        if result == 0 { return Err(io::Error::last_os_error()); }
    }
    let after = query_image()?;
    println!("FG LAB10-A IMAGE_LOAD after=0x{after:08x}");
    if !image_protected(after) {
        return Err(io::Error::other("image load policies not confirmed"));
    }
    println!("FG LAB10-A IMAGE_LOAD ACTIVE remote=BLOCK low_label=BLOCK; local Worker only");
    Ok(())
}

#[cfg(test)]
mod image_tests {
    use super::*;
    #[test] fn detects_loss_of_each_confirmed_policy(){
        for i in 0..3 {
            let mut now=[true;3];now[i]=false;
            assert!(!retained([true;3],now));
            assert!(retained(now,now));
            assert!(retained(now,[true;3]));
        }
    }
    #[test] fn both_flags_required() {
        for flags in 0..=7 {
            assert_eq!(image_protected(flags), flags & 3 == 3);
        }
    }
    #[test] fn existing_bits_preserved() {
        for flags in 0..=255 {
            assert_eq!(image_desired(flags) & flags, flags);
            assert!(image_protected(image_desired(flags)));
        }
    }
}
