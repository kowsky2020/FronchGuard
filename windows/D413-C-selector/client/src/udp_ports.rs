// Read-only IPv4 UDP table. No packet capture, memory access or injection.
use std::{ffi::c_void, io, net::IpAddr};
use fronchguard_protocol::MAX_UDP_PORTS;
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedUdpTable(table: *mut c_void, size: *mut u32, order: i32, af: u32, class: i32, reserved: u32) -> u32;
}
pub fn owned_ports(pid: u32, ip: IpAddr) -> io::Result<Vec<u16>> {
    let IpAddr::V4(ip)=ip else { return Err(io::Error::other("IPv4 LAB only")); };
    let addr=u32::from_ne_bytes(ip.octets());
    let mut size=0u32;
    let rc=unsafe { GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, 2, 1, 0) };
    if rc!=122 && rc!=0 { return Err(io::Error::from_raw_os_error(rc as i32)); }
    for _ in 0..4 {
        if !(4..=4*1024*1024).contains(&size) { return Err(io::Error::other("UDP table size")); }
        let mut words=vec![0u32; (size as usize).div_ceil(4)];
        let rc=unsafe { GetExtendedUdpTable(words.as_mut_ptr().cast(), &mut size, 0, 2, 1, 0) };
        if rc==122 { continue; }
        if rc!=0 { return Err(io::Error::from_raw_os_error(rc as i32)); }
        let n=words[0] as usize;
        if n>(words.len()-1)/3 || 4+n*12>size as usize { return Err(io::Error::other("UDP table truncated")); }
        let mut ports: Vec<u16>=words[1..1+n*3].chunks_exact(3)
            .filter(|r| r[2]==pid && (r[0]==0 || r[0]==addr))
            .map(|r| u16::from_be(r[1] as u16)).filter(|p| *p!=0).collect();
        ports.sort_unstable(); ports.dedup();
        if ports.len()>MAX_UDP_PORTS { return Err(io::Error::other("too many candidate ports")); }
        return Ok(ports);
    }
    Err(io::Error::other("UDP table changed repeatedly"))
}
