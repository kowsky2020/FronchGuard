#[test]
fn d34_cross_profile_continuity() {
    for p in [ir::STEAM,ir::GOLD] {
        let (mut g,s,ip,id)=setup(p);
        assert_eq!(g.decide(s,OK,false),D::Ready);
        assert_eq!(g.decide(s,d3::Evidence{runtime:d3::PARTIAL,..OK},false),D::Ready);
        let snap=g.review_snapshot(&id);
        assert_eq!((snap[0],snap[1],snap[7],snap[11],snap[15]),(2,d3::PARTIAL,1,1,1));
        let mut report=g.sessions[&s].integrity.as_ref().unwrap().report;
        report.sample+=1;
        assert_eq!(g.record_integrity(s,ir::Frame::Report(report)),ir::ACK_RECORDED);
        report.sample+=1;
        let other=3-p;
        g.approved.insert((other,report.manifest));
        let cross=ir::Report{profile:other,counts:[ir::total(other).unwrap() as u8,0,0,0],..report};
        assert_eq!(g.record_integrity(s,ir::Frame::Report(cross)),ir::ACK_REJECTED);
        report.manifest=[9;32];
        g.approved.insert((p,report.manifest));
        assert_eq!(g.record_integrity(s,ir::Frame::Report(report)),ir::ACK_REJECTED);
        assert_eq!(g.decide(s,OK,true),D::Invalid);
        assert_eq!(g.decide(s,OK,false),D::Invalid);
        assert!(!g.check(&id,ip));
        g.end(s);
        assert_eq!(g.review_snapshot(&id),[0;16]);
    }
}

#[test]
fn d34_observed_inventory() {
    for p in [ir::STEAM,ir::GOLD] {
        let (mut g,s,ip,id)=setup(p);
        assert_eq!(g.decide(s,OK,false),D::Ready);
        let (manifest,n)=baseline34(p).unwrap();
        let full=rr::Report{stage:rr::COMPLETE,profile:p,manifest,counts:[n,n,0,0,0,0],bytes:1,elapsed_ms:1};
        for (report,expected) in [
            (full,8),
            (rr::Report{profile:3-p,..full},1),
            (rr::Report{manifest:[6;32],..full},5),
            (rr::Report{counts:[n-1,n-1,0,0,0,0],..full},5),
            (rr::Report{counts:[n,n-1,1,0,0,0],..full},6),
            (rr::Report{counts:[n,n-1,0,1,0,0],..full},6),
            (rr::Report{counts:[n,n-1,0,0,1,0],..full},4),
            (rr::Report{counts:[n,n,0,0,0,1],..full},7),
            (rr::Report::marker(rr::SCANNING,p),3),
            (rr::Report::marker(rr::UNAVAILABLE,p),4),
        ] {
            g.sessions.get_mut(&s).unwrap().resource=Some(report);
            assert_eq!(g.review_snapshot(&id)[2],expected);
            assert!(g.check(&id,ip));
        }
        g.sessions.get_mut(&s).unwrap().last=Instant::now()-Duration::from_secs(30);
        assert_eq!(g.review_snapshot(&id)[0],1);
    }
}
