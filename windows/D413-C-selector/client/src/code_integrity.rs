//! A5: local observations for signed core images only. No writes or memory dumps.
use super::{Game, Inventory, Module, RTI_REQUIRED};
use ring::digest::{SHA256, digest};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    mem::size_of,
    os::windows::io::{AsRawHandle, OwnedHandle},
    time::Instant,
};
use windows_sys::Win32::System::{
    Diagnostics::Debug::ReadProcessMemory,
    Memory::{MEM_COMMIT, MEM_IMAGE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, VirtualQueryEx},
    ProcessStatus::{K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION},
};

const PAGE: usize = 4096;
const SAMPLES: usize = 8;
type Hash = [u8; 32];
fn hash(b: &[u8]) -> Hash {
    digest(&SHA256, b).as_ref().try_into().unwrap()
}

#[derive(Clone, Copy)]
struct Text {
    file: usize,
    rva: usize,
    pages: usize,
    preferred: usize,
    relocations: Option<(usize, usize)>,
}

// Read only the bounded PE headers of a file already matched to a signed row.
// Restrict sampling to whole, initialized pages of non-writable x86 .text.
fn text_section(h: &[u8], size: u32, file_len: u64) -> Option<Text> {
    let word =
        |i: usize| Some(u16::from_le_bytes(h.get(i..i.checked_add(2)?)?.try_into().ok()?) as usize);
    let dword =
        |i: usize| Some(u32::from_le_bytes(h.get(i..i.checked_add(4)?)?.try_into().ok()?) as usize);
    if h.get(..2)? != b"MZ" {
        return None;
    }
    let pe = dword(0x3c)?;
    if pe > 65536 || h.get(pe..pe + 4)? != b"PE\0\0" || word(pe + 4)? != 0x14c {
        return None;
    }
    let n = word(pe + 6)?;
    let opt = pe + 24;
    let len = word(pe + 20)?;
    if !(1..=96).contains(&n)
        || len < 96
        || word(opt)? != 0x10b
        || dword(opt + 56)? != size as usize
    {
        return None;
    }
    let headers = dword(opt + 60)?;
    let table = opt + len;
    if table + n * 40 > headers || headers > file_len as usize {
        return None;
    }
    let mut found = None;
    let mut relocations = None;
    for i in 0..n {
        let s = table + i * 40;
        let flags = dword(s + 36)?;
        if len >= 144 && dword(opt + 92)? > 5 {
            let (start, bytes) = (dword(opt + 136)?, dword(opt + 140)?);
            if (8..=1024 * 1024).contains(&bytes) {
                if let Some(delta) = start.checked_sub(dword(s + 12)?) {
                    if delta.checked_add(bytes)? <= dword(s + 16)? {
                        let off = dword(s + 20)?.checked_add(delta)?;
                        if relocations.is_some()
                            || off < headers
                            || off.checked_add(bytes)? > file_len as usize
                        {
                            return None;
                        }
                        relocations = Some((off, bytes));
                    }
                }
            }
        }
        if h.get(s..s + 8)? != b".text\0\0\0" {
            continue;
        }
        if found.is_some() || flags & 0xe0000020 != 0x60000020 {
            return None;
        }
        let (rva, file) = (dword(s + 12)?, dword(s + 20)?);
        let bytes = dword(s + 8)?.min(dword(s + 16)?);
        if bytes < PAGE
            || rva % PAGE != 0
            || rva < headers
            || file < headers
            || rva.checked_add(bytes)? > size as usize
            || file.checked_add(bytes)? > file_len as usize
        {
            return None;
        }
        found = Some(Text {
            file,
            rva,
            pages: bytes / PAGE,
            preferred: dword(opt + 28)?,
            relocations: None,
        });
    }
    found.map(|t| Text { relocations, ..t })
}

// Only derive the expected digest of sampled file bytes. No live addresses or
// process data are used as a relocation table. Unknown encodings stay unverified.
fn expected_pages(
    file: &mut File,
    text: Text,
    base: usize,
    pages: &mut [(usize, [u8; PAGE])],
) -> Option<()> {
    if base == text.preferred {
        return Some(());
    }
    let (off, len) = text.relocations?;
    let delta = u32::try_from(base)
        .ok()?
        .wrapping_sub(text.preferred as u32);
    let mut data = vec![0; len];
    file.seek(SeekFrom::Start(off as u64)).ok()?;
    file.read_exact(&mut data).ok()?;
    compare_relocations(&data, delta, pages)
}

fn compare_relocations(
    mut data: &[u8],
    delta: u32,
    pages: &mut [(usize, [u8; PAGE])],
) -> Option<()> {
    let mut previous_end = 0;
    while !data.is_empty() {
        let block = u32::from_le_bytes(data.get(..4)?.try_into().ok()?) as usize;
        let size = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?) as usize;
        if block % PAGE != 0 || size < 8 || size % 4 != 0 {
            return None;
        }
        for item in data.get(8..size)?.chunks_exact(2) {
            let entry = u16::from_le_bytes([item[0], item[1]]);
            match entry >> 12 {
                0 => continue,
                3 => (),
                _ => return None,
            }
            let pos = block.checked_add((entry & 4095) as usize)?;
            if pos < previous_end {
                return None;
            }
            previous_end = pos.checked_add(4)?;
            let mut word = [0; 4];
            let mut covered = 0;
            for (start, page) in pages.iter() {
                let lo = pos.max(*start);
                let hi = previous_end.min(*start + PAGE);
                if lo < hi {
                    word[lo - pos..hi - pos].copy_from_slice(&page[lo - start..hi - start]);
                    covered += hi - lo;
                }
            }
            if covered == 0 {
                continue;
            }
            if covered != 4 {
                return None;
            }
            let expected = u32::from_le_bytes(word).wrapping_add(delta).to_le_bytes();
            for (start, page) in pages.iter_mut() {
                let lo = pos.max(*start);
                let hi = previous_end.min(*start + PAGE);
                if lo < hi {
                    page[lo - *start..hi - *start].copy_from_slice(&expected[lo - pos..hi - pos]);
                }
            }
        }
        data = data.get(size..)?;
    }
    Some(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Unavailable,
    Protection,
    DiskMatch,
    Relocated,
    Different,
    Changed,
    Nonresident,
    ReadFailed,
}
const STATES: usize = 8;
fn residency(queried: bool, flags: usize) -> Result<(), State> {
    if !queried {
        Err(State::Unavailable)
    } else if flags & 1 == 0 {
        Err(State::Nonresident)
    } else {
        Ok(())
    }
}
struct Sample {
    offset: usize,
    disk: Hash,
    initial: Option<Hash>,
    state: State,
}
impl Sample {
    fn update(&mut self, observed: Result<Hash, State>, relocated: bool) {
        // Keep the first observation. Never silently rebase after a discrepancy.
        if self.state == State::Changed {
            return;
        }
        self.state = match observed {
            Err(reason) => reason,
            Ok(h) if self.initial.is_some_and(|prior| prior != h) => State::Changed,
            Ok(h) => {
                self.initial = Some(h);
                if relocated {
                    State::Relocated
                } else if h == self.disk {
                    State::DiskMatch
                } else {
                    State::Different
                }
            }
        };
    }
}
struct Image {
    #[cfg(feature = "a4-local")]
    label: String,
    name: String,
    base: usize,
    size: u32,
    relocation_unknown: bool,
    pages: Vec<Sample>,
}

fn read_code(reader: &OwnedHandle, image: &Image, offset: usize) -> Result<Hash, State> {
    let h = reader.as_raw_handle();
    if offset % PAGE != 0
        || offset
            .checked_add(PAGE)
            .is_none_or(|end| end > image.size as usize)
    {
        return Err(State::Unavailable);
    }
    let address = image.base.checked_add(offset).ok_or(State::Unavailable)?;
    let ptr = address as *mut std::ffi::c_void;
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: all output buffers use the SDK layouts and their actual sizes.
    if unsafe { VirtualQueryEx(h, ptr, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) }
        != size_of::<MEMORY_BASIC_INFORMATION>()
    {
        return Err(State::Unavailable);
    }
    if info.AllocationBase as usize != image.base
        || info.State != MEM_COMMIT
        || info.Type != MEM_IMAGE
        || info.Protect != PAGE_EXECUTE_READ
        || info.RegionSize < PAGE
    {
        return Err(State::Protection);
    }
    let mut ws = PSAPI_WORKING_SET_EX_INFORMATION {
        VirtualAddress: ptr,
        ..Default::default()
    };
    // Valid bit is checked before reading to avoid deliberately paging in cold code.
    let queried = unsafe {
        K32QueryWorkingSetEx(
            h,
            (&raw mut ws).cast(),
            size_of::<PSAPI_WORKING_SET_EX_INFORMATION>() as u32,
        )
    } != 0;
    // The SDK record was zero-initialized. Never interpret flags on query failure.
    residency(queried, unsafe { ws.VirtualAttributes.Flags })?;
    let mut buf = [0u8; PAGE];
    let mut n = 0;
    if unsafe { ReadProcessMemory(h, ptr, buf.as_mut_ptr().cast(), buf.len(), &mut n) } == 0
        || n != PAGE
    {
        return Err(State::ReadFailed);
    }
    Ok(hash(&buf))
}

#[derive(Default)]
pub(super) struct Plan {
    generation: u64,
    images: Vec<Image>,
    reader: Option<OwnedHandle>,
    cursor: usize,
    previous: Option<[usize; STATES]>,
    peak_us: u128,
}
impl Plan {
    pub(super) fn owns(&self,generation:u64)->bool{generation!=0 && self.generation==generation}
    pub(super) fn verdict(&self,generation:u64)->u8{
        use fronchguard_protocol::admission as d;
        if self.generation!=generation || self.previous.is_none(){return d::STARTING;}
        let mut partial=false;
        let mut missing=false;
        for image in &self.images {
            let mut matched=false;
            for page in &image.pages {
                match page.state{
                    State::Changed|State::Different=>return d::MEMORY,
                    State::DiskMatch=>matched=true,
                    State::Nonresident=>partial=true,
                    _=>missing=true,
                }
            }
            missing|=!matched;
        }
        if missing || self.images.len()!=RTI_REQUIRED.len(){d::STALE}
        else if partial{d::PARTIAL}else{d::CURRENT}
    }
    pub(super) fn add(&mut self, rel: &str, m: &Module, mut file: File) -> io::Result<()> {
        if !RTI_REQUIRED.contains(&rel) || self.images.len() >= RTI_REQUIRED.len() {
            return Ok(());
        }
        let len = file.metadata()?.len();
        let mut h = vec![0; len.min(65536) as usize];
        file.rewind()?;
        file.read_exact(&mut h)?;
        let Some(text) = text_section(&h, m.size, len) else {
            return Err(io::Error::other("unsupported code section"));
        };
        let mut pages = Vec::new();
        let count = text.pages.min(SAMPLES);
        for i in 0..count {
            let delta = (i * (text.pages - 1) / (count - 1).max(1)) * PAGE;
            file.seek(SeekFrom::Start((text.file + delta) as u64))?;
            let mut page = [0u8; PAGE];
            file.read_exact(&mut page)?;
            pages.push((text.rva + delta, page));
        }
        let relocation_unknown = expected_pages(&mut file, text, m.base, &mut pages).is_none();
        let pages = pages
            .into_iter()
            .map(|(offset, page)| Sample {
                offset,
                disk: hash(&page),
                initial: None,
                state: State::Unavailable,
            })
            .collect();
        self.images.push(Image {
            #[cfg(feature = "a4-local")]
            label: rel.to_owned(),
            name: super::key(&m.path),
            base: m.base,
            size: m.size,
            relocation_unknown,
            pages,
        });
        Ok(())
    }

    pub(super) fn arm(&mut self, generation: u64, game: &Game) -> bool {
        if generation == 0 || self.images.len() != RTI_REQUIRED.len() {
            return false;
        }
        let Ok(reader) = game.code_reader() else {
            return false;
        };
        self.reader = Some(reader);
        self.generation = generation;
        true
    }

    pub(super) fn tick(&mut self, generation: u64, rows: &Inventory) -> Option<String> {
        if generation == 0 || self.generation != generation {
            return None;
        }
        let reader = self.reader.as_ref()?;
        if self
            .images
            .iter()
            .any(|i| rows.get(&i.name).map(super::layout) != Some((i.base, i.size)))
        {
            return None;
        }
        let started = Instant::now();
        let first = self.previous.is_none();
        let mut counts = [0usize; STATES];
        let mut attempts = 0;
        for image in &mut self.images {
            let n = image.pages.len();
            for j in 0..n {
                if first || j == self.cursor % n {
                    attempts += 1;
                    let offset=image.pages[j].offset;
                    let mut result = read_code(reader, image, offset);
                    let page=&image.pages[j];
                    // Only recheck a new discrepancy. Never touch a nonresident page intentionally.
                    if let Ok(h)=result {
                        if !matches!(page.state,State::Different|State::Changed) &&
                           (page.initial.is_some_and(|prior|prior!=h)||(!image.relocation_unknown && page.disk!=h)){
                            attempts+=1;
                            if read_code(reader,image,offset)!=Ok(h){result=Err(State::ReadFailed);}
                        }
                    }
                    image.pages[j].update(result, image.relocation_unknown);
                }
                counts[image.pages[j].state as usize] += 1;
            }
        }
        if !first {
            self.cursor = self.cursor.wrapping_add(1);
        }
        let us = started.elapsed().as_micros();
        if !first {
            self.peak_us = self.peak_us.max(us);
        }
        let changed = self.previous.replace(counts) != Some(counts);
        let checkpoint =
            self.cursor == SAMPLES || (cfg!(feature = "a4-local") && self.cursor % SAMPLES == 0);
        if !changed && !checkpoint {
            return None;
        }
        #[cfg(feature = "a4-local")]
        let detail = {
            let mut text = format!(" tick={}", self.cursor);
            for image in &self.images {
                use std::fmt::Write;
                let matched = image
                    .pages
                    .iter()
                    .filter(|p| p.state == State::DiskMatch)
                    .count();
                let _ = write!(text, " {}={matched}/{}", image.label, image.pages.len());
            }
            text
        };
        #[cfg(not(feature = "a4-local"))]
        let detail = "";
        let [
            query_failed,
            protection,
            disk,
            relocated,
            different,
            changed,
            nonresident,
            read_failed,
        ] = counts;
        let unavailable = query_failed + read_failed + nonresident;
        crate::security_events::memory(generation, counts);
        Some(format!(
            "A5 CODE_SAMPLE generation={generation} reads={attempts} disk_match={disk} relocated_unverified={relocated} different={different} changed={changed} protection={protection} unavailable={unavailable} nonresident={nonresident} query_failed={query_failed} read_failed={read_failed} elapsed_us={us} periodic_peak_us={}{detail}",
            self.peak_us
        ))
    }
}
#[cfg(test)]
pub(super) fn check_signed_headers(
    root: &std::path::Path,
    profile: crate::integrity::Profile,
) -> io::Result<()> {
    // Sizes from the controlled, authenticated A4 loader inventories.
    let sizes = match profile {
        crate::integrity::Profile::Steam => [45056, 21667840, 1388544],
        crate::integrity::Profile::Gold => [45056, 63594496, 2551808],
    };
    let mut plan = Plan::default();
    for (&rel, size) in RTI_REQUIRED.iter().zip(sizes) {
        let path = root.join(rel);
        let module = Module {
            path: path.clone(),
            size,
            base: 0x42000000,
        };
        plan.add(rel, &module, File::open(path)?)?;
        let image = plan.images.last().unwrap();
        eprintln!(
            "A5 disk {} {rel} pages={} synthetic_relocation_checked={}",
            profile.name(),
            image.pages.len(),
            !image.relocation_unknown
        );
    }
    assert_eq!(plan.images.len(), 3);
    Ok(())
}

#[cfg(test)]
pub(super) fn exercise_fixture(
    state: &super::ScanState,
    game: &Game,
    root: &std::path::Path,
    rows: &Inventory,
) {
    let mut plan = Plan::default();
    for rel in RTI_REQUIRED {
        let path = root.join(rel);
        let m = &rows[&super::key(&path)];
        plan.add(rel, m, File::open(path).unwrap()).unwrap();
    }
    assert!(plan.arm(1, game));
    assert!(plan.tick(2, rows).is_none());
    assert!(plan.tick(1, &Inventory::new()).is_none());
    let first = plan.tick(1, rows).unwrap();
    eprintln!("A5 fixture {first}");
    #[cfg(feature = "a4-local")]
    {
        assert!(first.contains(" tick=0 "));
        for rel in RTI_REQUIRED {
            assert!(first.contains(&format!(" {rel}=")));
        }
        assert!(!first.contains(&root.to_string_lossy().to_string()));
    }
    let counts = plan.previous.unwrap();
    assert!(counts.iter().sum::<usize>() <= 3 * SAMPLES);
    assert!(counts[State::DiskMatch as usize] > 0);
    assert_eq!(counts[State::Different as usize], 0);
    let mut times = Vec::new();
    for i in 0..100 {
        let start = Instant::now();
        let line = plan.tick(1, rows);
        times.push(start.elapsed().as_nanos());
        if i == 7 || (cfg!(feature = "a4-local") && i == 15) {
            let line = line.unwrap();
            assert!(line.contains("reads=3 "));
            #[cfg(feature = "a4-local")]
            assert!(line.contains(&format!(" tick={} ", i + 1)));
        }
    }
    times.sort_unstable();
    eprintln!(
        "A5 fixture 100 ticks p50_ns={} p95_ns={} max_ns={}",
        times[49], times[94], times[99]
    );
    assert_eq!(plan.previous.unwrap()[State::Changed as usize], 0);
    *state.code.lock().unwrap() = Some(plan);
    assert!(
        state
            .code_tick(1, false, Some(rows))
            .unwrap()
            .contains("continuity_lost")
    );
    assert!(state.code.lock().unwrap().is_none());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a8_gaps_do_not_become_differences() {
        assert_eq!(residency(false, 1), Err(State::Unavailable));
        assert_eq!(residency(true, 2), Err(State::Nonresident));
        assert_eq!(residency(true, 1), Ok(()));
        let mut page = Sample {
            offset: PAGE,
            disk: [7; 32],
            initial: None,
            state: State::Unavailable,
        };
        for gap in [State::Unavailable, State::ReadFailed, State::Nonresident] {
            page.update(Err(gap), false);
            assert_eq!(page.state, gap);
            assert!(page.initial.is_none());
        }
        page.update(Ok([7; 32]), false);
        assert_eq!(page.state, State::DiskMatch);
    }
    #[test]
    fn relocation_bounds_and_signed_reference() {
        let mut pages = vec![(4096, [0u8; PAGE])];
        let data = [0, 16, 0, 0, 12, 0, 0, 0, 4, 48, 0, 0];
        compare_relocations(&data, 0x1234, &mut pages).unwrap();
        assert_eq!(&pages[0].1[4..8], &[0x34, 0x12, 0, 0]);
        for i in 1..data.len() {
            assert!(compare_relocations(&data[..i], 1, &mut pages).is_none());
        }
        for (index, value) in [(0, 1), (4, 0), (4, 10), (9, 0xa0), (11, 48)] {
            let mut malformed = data;
            malformed[index] = value;
            assert!(compare_relocations(&malformed, 1, &mut pages).is_none());
        }
        assert!(
            compare_relocations(&[0, 16, 0, 0, 12, 0, 0, 0, 255, 63, 0, 0], 1, &mut pages)
                .is_none()
        );
    }
    #[test]
    fn d3_memory_coverage(){
        use fronchguard_protocol::admission as d;
        let page=|state|Sample{offset:PAGE,disk:[7;32],initial:None,state};
        let mut p=Plan{generation:2,previous:Some([0;STATES]),..Default::default()};
        for &name in RTI_REQUIRED{
            p.images.push(Image{
                #[cfg(feature="a4-local")] label:name.to_owned(),
                name:name.to_owned(),base:0,size:8192,relocation_unknown:false,
                pages:vec![page(State::DiskMatch),page(State::DiskMatch)],
            });
        }
        assert_eq!(p.verdict(1),d::STARTING);
        assert_eq!(p.verdict(2),d::CURRENT);
        p.images[0].pages[1].state=State::Nonresident;
        assert_eq!(p.verdict(2),d::PARTIAL);
        for gap in [State::Unavailable,State::Nonresident,State::ReadFailed,State::Protection,State::Relocated]{
            p.images[0].pages[0].state=gap;
            assert_eq!(p.verdict(2),d::STALE);
        }
        for difference in [State::Different,State::Changed]{
            p.images[1].pages[0].state=difference;
            assert_eq!(p.verdict(2),d::MEMORY);
        }
    }
    fn header() -> Vec<u8> {
        let mut h = vec![0u8; 1024];
        h[..2].copy_from_slice(b"MZ");
        h[60] = 64;
        h[64..68].copy_from_slice(b"PE\0\0");
        h[68..70].copy_from_slice(&0x14cu16.to_le_bytes());
        h[70] = 1;
        h[84] = 224;
        h[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
        h[312..317].copy_from_slice(b".text");
        for (p, n) in [
            (144, 0x5000u32),
            (148, 1024),
            (320, 0x3100),
            (324, 4096),
            (328, 0x2800),
            (332, 1024),
            (348, 0x60000020),
        ] {
            h[p..p + 4].copy_from_slice(&n.to_le_bytes());
        }
        h
    }
    #[test]
    fn only_whole_initialized_pages() {
        let h = header();
        let text = text_section(&h, 0x5000, 0x4000).unwrap();
        assert_eq!((text.file, text.rva, text.pages), (1024, 4096, 2));
        assert!(text_section(&h, 0x4000, 0x4000).is_none());
        assert!(text_section(&h, 0x5000, 0x2400).is_none());
        for end in 0..352 {
            assert!(text_section(&h[..end], 0x5000, 0x4000).is_none());
        }
    }
    #[test]
    fn reject_malformed_writable_or_unmapped() {
        for (i, b) in [
            (0, 0),
            (63, 255),
            (64, 0),
            (69, 2),
            (70, 97),
            (89, 2),
            (312, 0),
            (324, 1),
            (335, 255),
            (351, 0xe0),
        ] {
            let mut h = header();
            h[i] = b;
            assert!(text_section(&h, 0x5000, 0x4000).is_none(), "{i}");
        }
    }
    #[test]
    fn change_survives_missing_data_and_restore() {
        let good = hash(b"fixture");
        let mut s = Sample {
            offset: PAGE,
            disk: good,
            initial: None,
            state: State::Unavailable,
        };
        s.update(Ok(good), false);
        assert_eq!(s.state, State::DiskMatch);
        s.update(Err(State::Unavailable), false);
        assert_eq!(s.state, State::Unavailable);
        s.update(Ok(hash(b"synthetic difference")), false);
        s.update(Ok(good), false);
        assert_eq!(s.state, State::Changed);
    }
    #[test]
    fn relocation_never_certifies_a_difference() {
        for (relocated, expected) in [(true, State::Relocated), (false, State::Different)] {
            let mut s = Sample {
                offset: PAGE,
                disk: [1; 32],
                initial: None,
                state: State::Unavailable,
            };
            s.update(Err(State::Protection), relocated);
            assert!(s.initial.is_none());
            s.update(Ok([2; 32]), relocated);
            assert_eq!(s.state, expected);
        }
    }
    #[test]
    fn wrong_process_creation_is_rejected() {
        let mut game = Game::test_process().unwrap();
        game.created -= 1;
        assert!(game.code_reader().is_err());
    }
}
