#[test]
#[ignore = "requires temporary isolated PKI"]
fn d3_mtls() {
    let pki=std::env::var_os("FG_TEST_PKI").unwrap();
    let dir=Path::new(&pki);
    let server=Arc::new(crate::config(dir).unwrap());
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();
    let ip:IpAddr="127.0.0.1".parse().unwrap();
    for profile in [ir::STEAM,ir::GOLD] {
        let gate=Arc::new(Mutex::new(Gate::with_approved([(profile,[42;32])].into())));
        let (mut c,t)=connect(&listener,&server,&gate,cfg(dir,"client-a"),d3::VERSION);
        let code=gate.lock().unwrap().challenge(A,ip).unwrap();
        let n=ir::total(profile).unwrap();
        let disk=ir::Report{sample:1,age_secs:0,profile,reference:ir::SIGNED,manifest:[42;32],counts:[n as u8,0,0,0]};
        let image=lr::Report{stage:lr::OBSERVED,profile,age_secs:0,manifest:[42;32],counts:[n,n,n,0,0,0,0]};
        for (seq,runtime,expected) in [(1,d3::STARTING,D::Pending),(2,d3::CURRENT,D::Ready),(3,d3::MEMORY,D::Memory)]{
            fg::write_sequence(&mut c,seq).unwrap();
            fg::write_pair(&mut c,(seq==1).then_some(code.as_str())).unwrap();
            fg::write_udp_ports(&mut c,&[]).unwrap();
            ir::write(&mut c,(seq==2).then_some(&disk)).unwrap();
            rr::write(&mut c,None).unwrap();
            lr::write(&mut c,(seq==2).then_some(&image)).unwrap();
            d3::Evidence{windows:255,runtime}.write(&mut c).unwrap();
            assert_eq!(fg::read_sequence(&mut c).unwrap(),seq);
            let mut bytes=[0;5];
            std::io::Read::read_exact(&mut c,&mut bytes).unwrap();
            assert_eq!(bytes[3],1);
            assert_eq!(D::read(&mut c,true).unwrap(),expected);
            assert_eq!(gate.lock().unwrap().check(A,ip),seq==2);
        }
        drop(c);
        assert!(t.join().unwrap());
        assert!(gate.lock().unwrap().sessions.is_empty());
    }
}
#[test]
#[ignore = "requires temporary isolated PKI"]
fn d3_reject_v8(){
    let pki=std::env::var_os("FG_TEST_PKI").unwrap();
    let dir=Path::new(&pki);
    let server=Arc::new(crate::config(dir).unwrap());
    let gate=Arc::new(Mutex::new(Gate::default()));
    let l=TcpListener::bind("127.0.0.1:0").unwrap();
    let sock=TcpStream::connect(l.local_addr().unwrap()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (incoming,_)=l.accept().unwrap();
    let g=gate.clone();
    let t=std::thread::spawn(move||crate::serve(incoming,server,g).is_err());
    let name=rustls::pki_types::ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into());
    let mut client=StreamOwned::new(ClientConnection::new(cfg(dir,"client-a"),name).unwrap(),sock);
    fg::write_version(&mut client,lr::VERSION).unwrap();
    assert_eq!(fg::read_status(&mut client).unwrap(),fg::REJECTED);
    drop(client);
    assert!(t.join().unwrap());
    assert!(gate.lock().unwrap().sessions.is_empty());
}
