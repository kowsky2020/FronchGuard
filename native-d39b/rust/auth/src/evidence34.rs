// Included in gate.rs. All values are scoped to a single mTLS session.
#[derive(Default)]
struct Runtime33 {
    pin: Option<(u8,[u8;32],u8)>,
    last: Option<u8>,
    current: u32,
    partial: u32,
    drops: u32,
}
impl Runtime33 {
    fn observe(&mut self, state: u8) {
        if state == d3::CURRENT {
            self.current = self.current.saturating_add(1);
        } else if state == d3::PARTIAL {
            self.partial = self.partial.saturating_add(1);
            if self.last == Some(d3::CURRENT) {
                self.drops = self.drops.saturating_add(1);
            }
        }
        self.last = Some(state);
    }
}

// Observed RC6 resource inventories. They are not signed admission profiles.
fn baseline34(profile: u8) -> Option<([u8;32],u32)> {
    let (hex,n) = match profile {
        ir::STEAM => ("91686b262f27d21d86e857555e1f206e295c7091786628b24037a434d791c1e9",4185),
        ir::GOLD => ("30ba19b2b4013f81e7469615028ba0c4fbad4f3f65935fe25c2c7630a7c78236",4560),
        _ => return None,
    };
    Some((ir::parse_hex(hex)?,n))
}

fn resources34(s:&Session) -> u8 {
    let Some(r)=s.resource else {return 0};
    let Some(i)=&s.integrity else {return 0};
    if r.profile!=i.report.profile {return 1}
    if !r.valid() {return 2}
    if r.stage==rr::SCANNING {return 3}
    if r.stage!=rr::COMPLETE {return 4}
    if baseline34(r.profile)!=Some((r.manifest,r.counts[0])) {return 5}
    if r.counts[2]!=0 || r.counts[3]!=0 {return 6}
    if r.counts[4]!=0 {return 4}
    if r.counts[5]!=0 {return 7}
    8
}

impl Gate {
    // Separate diagnostic ABI. No lease renewal or extension of the v9 wire format.
    pub(crate) fn review_snapshot(&self,id:&str)->[u8;16] {
        let mut out=[0;16];
        let Some(s)=self.owner(id) else {return out};
        if !Self::heartbeat_fresh(s) || !Self::connection_fresh(s) {
            out[0]=1;return out
        }
        out[0]=2;
        out[1]=s.runtime33.last.unwrap_or(255);
        out[2]=resources34(s);
        out[3]=s.decision as u8;
        for (i,n) in [s.runtime33.current,s.runtime33.partial,s.runtime33.drops].iter().enumerate(){
            out[4+4*i..8+4*i].copy_from_slice(&n.to_be_bytes());
        }
        out
    }
}
