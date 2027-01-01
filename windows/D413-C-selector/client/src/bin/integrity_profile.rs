#[cfg(windows)] #[path="../integrity.rs"] mod integrity;
#[cfg(windows)] fn run()->std::io::Result<()> {
    use std::path::Path;
    let a:Vec<String>=std::env::args().skip(1).collect();
    if a.len()!=4 {return Err(std::io::Error::other("usage: fronchguard-integrity capture|check steam|goldclient <hl.exe> <output.tsv|profile_directory>"));}
    let p=integrity::Profile::parse(&a[1])?;let root=integrity::game_root(Path::new(&a[2]),p)?;
    match a[0].as_str(){"capture"=>{integrity::capture(&root,p,Path::new(&a[3]))?;println!("OBSERVED PROFILE SAVED; not a trusted original");Ok(())},"check"=>integrity::check(&root,Path::new(&a[3]),p,&mut std::io::stdout().lock(),&||false),_=>Err(std::io::Error::other("unknown action"))}
}
#[cfg(windows)] fn main(){if let Err(e)=run(){eprintln!("INTEGRITY ERROR: {e}");std::process::exit(1);}}
#[cfg(not(windows))] fn main(){println!("Windows only");}
