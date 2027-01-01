#[cfg(windows)] #[path="../integrity.rs"] mod integrity;
#[cfg(windows)] #[path="../resources.rs"] mod resources;
#[cfg(windows)] fn run()->std::io::Result<()>{
    use std::path::Path;
    let a:Vec<_>=std::env::args().skip(1).collect();
    if a.len()!=4{return Err(std::io::Error::other("usage: fronchguard-resources capture|check steam|goldclient <absolute hl.exe> <output.tsv|profile-dir>"));}
    let p=integrity::Profile::parse(&a[1])?;let root=integrity::game_root(Path::new(&a[2]),p)?;
    match a[0].as_str(){"capture"=>resources::capture(&root,p.name(),Path::new(&a[3])),"check"=>resources::check(&root,p.name(),Path::new(&a[3]),&mut std::io::stdout().lock()),_=>Err(std::io::Error::other("invalid action"))}
}
#[cfg(windows)] fn main(){if let Err(e)=run(){eprintln!("RESOURCE ERROR: {e}");std::process::exit(1);}}
#[cfg(not(windows))] fn main(){eprintln!("Windows only");std::process::exit(1);}
