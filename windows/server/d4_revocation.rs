// Explicit opt-in. Public certificates and CRLs only, no TLS signing material.
#[test]
#[ignore = "requires the public D4 fixtures and a current CRL"]
fn d4_public_revocation() {
    use crate::universal_trust::{client_verifier, recheck_client};
    use rustls::{CertificateError, Error, pki_types::UnixTime};
    let read = |name| std::fs::read(std::env::var_os(name).unwrap()).unwrap();
    let cert = |name| {
        let bytes = read(name);
        let mut input = bytes.as_slice();
        let mut certs = rustls_pemfile::certs(&mut input);
        let leaf = certs.next().unwrap().unwrap();
        assert!(certs.next().is_none());
        leaf
    };
    let ca = read("FG_D4_CA");
    let prior = client_verifier(&ca, &read("FG_D4_BEFORE")).unwrap();
    let current = client_verifier(&ca, &read("FG_D4_CRL")).unwrap();
    let stale = client_verifier(&ca, &read("FG_D4_OLD")).unwrap();
    let good = cert("FG_D4_GOOD");
    let revoked = cert("FG_D4_REVOKED");
    let now = UnixTime::now();
    // Replay both signed CRLs during their overlap. Never change the host clock.
    let at = std::env::var("FG_D4_AT").unwrap().parse::<u64>().unwrap();
    let replay = UnixTime::since_unix_epoch(std::time::Duration::from_secs(at));
    recheck_client(&*prior, &revoked, replay).unwrap();
    recheck_client(&*prior, &good, replay).unwrap();
    recheck_client(&*stale, &good, replay).unwrap();
    let denied = recheck_client(&*stale, &revoked, replay).unwrap_err();
    assert!(matches!(denied.downcast_ref::<Error>(),
        Some(Error::InvalidCertificate(CertificateError::Revoked))));
    recheck_client(&*current, &good, now).unwrap();
    assert!(recheck_client(&*stale, &good, now).is_err());
    for profile in [ir::STEAM, ir::GOLD] {
        let (mut g, sid, ip, id) = setup(profile);
        assert_eq!(g.decide(sid, OK, false), D::Ready);
        // Same NAT, different slot and challenge. Preserve the second session.
        let other = "b".repeat(32);
        let keep = g.begin(ip).unwrap();
        let challenge = g.challenge(&other, ip).unwrap();
        assert_eq!(g.beat(keep,Some(&challenge),None),Some(fg::PAIR_OK));
        let n = ir::total(profile).unwrap();
        let disk = ir::Report { sample:1, age_secs:1, profile, reference:ir::SIGNED,
            manifest:[7;32], counts:[n as u8,0,0,0] };
        let loaded = lr::Report { profile, stage:lr::OBSERVED, age_secs:1,
            manifest:[7;32], counts:[n,n,n,0,0,0,0] };
        assert_eq!(g.record_integrity(keep,ir::Frame::Report(disk)),ir::ACK_RECORDED);
        assert_eq!(g.record_loaded(keep,lr::Frame::Report(loaded)),lr::ACK_RECORDED);
        assert_eq!(g.decide(keep, OK, false), D::Ready);
        let gate = std::sync::Arc::new(std::sync::Mutex::new(g));
        let before = {
            let mut state = gate.lock().unwrap();
            [state.native_step(&id,ip,1234,false).unwrap()[0],
             state.native_step(&other,ip,1235,false).unwrap()[0]]
        };
        assert_eq!(before, [2, 2]);
        let check = || {
            let _lease = crate::Lease(sid, gate.clone());
            // Re-evaluate the same certificate at the same time after switching CRLs.
            recheck_client(&*stale, &revoked, replay)
        };
        let err = check().unwrap_err();
        assert!(matches!(err.downcast_ref::<Error>(),
            Some(Error::InvalidCertificate(CertificateError::Revoked))));
        let mut state = gate.lock().unwrap();
        assert!(!state.check(&id, ip));
        assert_eq!(state.decide(sid, OK, false), D::Invalid);
        recheck_client(&*stale, &good, replay).unwrap();
        let after = [state.native_step(&id,ip,1234,false).unwrap()[0],
                     state.native_step(&other,ip,1235,false).unwrap()[0]];
        assert_eq!(after, [3, 2]);
        assert_eq!(state.decide(keep, OK, false), D::Ready);
        let reconnect = recheck_client(&*current, &revoked, now).unwrap_err();
        assert!(matches!(reconnect.downcast_ref::<Error>(),
            Some(Error::InvalidCertificate(CertificateError::Revoked))));
        recheck_client(&*current, &good, now).unwrap();
        // Test-only replay input for the fake-engine hook harness, no peer identifiers.
        println!("D7_GATE {profile} {} {} {} {}", before[0], before[1], after[0], after[1]);
    }
}
