// Included only in d3_tests in a disposable Linux build. No private key material.
#[test]
#[ignore = "requires a running disposable Central and public D10 fixtures"]
fn central_d10_combined() {
    use crate::universal_trust as u;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;
    use rustls::pki_types::UnixTime;
    let base=std::path::PathBuf::from(std::env::var_os("FG_CONTROL_TEST").unwrap());
    let read=|name:&str|std::fs::read(base.join(name)).unwrap();
    let client=u::certificate(&read("player.crt")).unwrap();
    let server=u::certificate(&read("server.crt")).unwrap();
    let cv=u::client_verifier(&read("client-ca.crt"),&read("client.crl")).unwrap();
    let sv=u::server_verifier(&read("server-ca.crt"),&read("server.crl")).unwrap();
    let now=UnixTime::now();
    u::recheck_client(&*cv,&client,now).unwrap();
    u::recheck_server(&sv,&server,"192.0.2.10".parse().unwrap(),now).unwrap();
    assert!(u::recheck_client(&*cv,&u::certificate(&read("0.crt")).unwrap(),now).is_err());
    let fp=|cert:&[u8]|ring::digest::digest(&ring::digest::SHA256,cert).as_ref()
        .iter().map(|v|format!("{v:02x}")).collect::<String>();
    let wire=String::from_utf8(read("request.json")).unwrap()
        .replace("CLIENT_FP",&fp(client.as_ref())).replace("SERVER_FP",&fp(server.as_ref()));
    let policy=|| ->std::io::Result<bool>{
        let mut sock=UnixStream::connect(base.join("state/central.sock"))?;
        sock.set_read_timeout(Some(Duration::from_secs(2)))?;
        sock.set_write_timeout(Some(Duration::from_secs(2)))?;
        sock.write_all(wire.as_bytes())?;
        let mut bytes=Vec::new();
        sock.take(512).read_to_end(&mut bytes)?;
        match bytes.as_slice(){
            b"{\"ok\":true,\"result\":{\"policy\":\"eligible\",\"requires\":\"Auth-v9+mTLS+D3\",\"cache\":false}}\n"=>Ok(true),
            b"{\"ok\":false,\"error\":\"denied\"}\n"=>Ok(false),
            _=>Err(std::io::Error::other("Unexpected reply")),
        }
    };
    let expected=std::env::var("FG_CONTROL_EXPECT").unwrap()=="allow";
    for profile in [ir::STEAM,ir::GOLD]{
        let (mut gate,sid,ip,id)=setup(profile);
        let allowed=policy().unwrap();
        assert_eq!(allowed,expected);
        let locally_ready=gate.decide(sid,OK,false)==D::Ready;
        assert!(locally_ready);
        if !allowed {gate.end(sid);}
        assert_eq!(gate.check(&id,ip),expected);
        let (mut invalid,bad,_,_)=setup(profile);
        assert_ne!(invalid.decide(bad,d3::Evidence{windows:0,runtime:OK.runtime},false),D::Ready);
    }
}
