#[cfg(test)]
#[test]
fn d39b_guard_deadlines() {
    use std::os::unix::net::UnixListener;
    let g=Guard::new(b"synthetic server",b"synthetic player");
    let dir=std::env::current_dir().unwrap().join(format!("guard39b-{}",std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path=dir.join("mock.sock");
    for (delay,reply,allowed) in [(0,"OK\n",true),(260,"OK\n",true),(260,"NO\n",false),
            (0,"OK\nx",false),(0,"OK",false),(0,"",false),(430,"OK\n",false)]{
        let listener=UnixListener::bind(&path).unwrap();
        let worker=std::thread::spawn(move||{
            let (mut sock,_)=listener.accept().unwrap();
            let mut request=[0;130];
            sock.read_exact(&mut request).unwrap();
            std::thread::sleep(Duration::from_millis(delay));
            let _=sock.write_all(reply.as_bytes());
        });
        assert_eq!(g.check(&path).is_ok(),allowed,"delay {delay}, reply {reply:?}");
        worker.join().unwrap();
        std::fs::remove_file(&path).unwrap();
    }
    assert!(g.check(&path).is_err());
    std::fs::remove_dir(dir).unwrap();
}
