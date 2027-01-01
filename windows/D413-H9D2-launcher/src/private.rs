use anyhow::{Result, ensure};
use std::{os::windows::ffi::OsStrExt, path::Path};

pub fn private_dir(p: &Path) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::CreateDirectoryW,
    };
    let acl: Vec<_> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)\0"
        .encode_utf16()
        .collect();
    let path: Vec<_> = p.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        let mut desc = std::ptr::null_mut();
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                acl.as_ptr(),
                1,
                &mut desc,
                std::ptr::null_mut()
            ) != 0,
            "ACL no disponible"
        );
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as _,
            lpSecurityDescriptor: desc,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(path.as_ptr(), &sa);
        let error = std::io::Error::last_os_error();
        LocalFree(desc);
        if ok == 0 {
            return Err(error.into());
        }
    }
    Ok(())
}
