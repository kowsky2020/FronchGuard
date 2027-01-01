//! Native account preferences and renewal credentials. DPAPI current-user scope.
use super::{plain, root, private_dir, identity, d16_tpm};
use anyhow::{Context, Result, ensure};
use ring::rand::{SecureRandom, SystemRandom};
use std::{fs, io::{Read, Write}, os::windows::fs::OpenOptionsExt, path::PathBuf, ptr};
use zeroize::{Zeroize, Zeroizing};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN},
};

pub type Secret = Zeroizing<String>;

pub fn valid_hex(s: &str, n: usize) -> bool {
    s.len()==n && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub fn gid_ok(g: &str) -> bool {
    g.strip_prefix("FG-").is_some_and(|id| valid_hex(id,32))
}
fn login_ok(s: &str) -> bool {
    !s.is_empty() && s.len()<=254 && s.bytes().all(|b| b.is_ascii_graphic())
}
pub struct Record {
    pub login: String,
    pub gid: String,
    pub refresh: Secret,
}
impl Record {
    fn valid(&self) -> bool {
        login_ok(&self.login) && ((self.gid.is_empty() && self.refresh.is_empty())
            || (gid_ok(&self.gid) && valid_hex(&self.refresh,64) && !self.refresh.bytes().all(|b|b==b'0')))
    }
    fn encode(&self) -> Result<Secret> {
        ensure!(self.valid(),"Preferencias inválidas");
        Ok(Zeroizing::new(format!("FG-H7-1\n{}\n{}\n{}",self.login,self.gid,self.refresh.as_str())))
    }
    fn parse(raw: &str) -> Result<Self> {
        let v: Vec<_>=raw.split('\n').collect();
        ensure!(v.len()==4 && v[0]=="FG-H7-1");
        let r=Self {login:v[1].into(),gid:v[2].into(),refresh:Zeroizing::new(v[3].into())};
        ensure!(r.valid());
        Ok(r)
    }
}
fn crypt(data: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(!data.is_empty() && data.len()<=8192);
    let mut input=Zeroizing::new(data.to_vec());
    let src=CRYPT_INTEGER_BLOB { cbData:input.len() as u32, pbData:input.as_mut_ptr() };
    let mut out=CRYPT_INTEGER_BLOB { cbData:0,pbData:ptr::null_mut() };
    // No LOCAL_MACHINE flag: use the current Windows user's DPAPI scope.
    let success=unsafe {
        if protect {
            CryptProtectData(&src,ptr::null(),ptr::null(),ptr::null(),ptr::null(),CRYPTPROTECT_UI_FORBIDDEN,&mut out)
        } else {
            CryptUnprotectData(&src,ptr::null_mut(),ptr::null(),ptr::null(),ptr::null(),CRYPTPROTECT_UI_FORBIDDEN,&mut out)
        }
    };
    if success==0 { return Err(std::io::Error::last_os_error().into()); }
    let result=unsafe {
        let result=if !out.pbData.is_null() && out.cbData>0 && out.cbData<=8192 {
            let data=std::slice::from_raw_parts_mut(out.pbData,out.cbData as usize);
            let copy=Zeroizing::new(data.to_vec());
            data.zeroize();
            Ok(copy)
        } else { Err(anyhow::anyhow!("DPAPI: tamaño inválido")) };
        if !out.pbData.is_null() { LocalFree(out.pbData.cast()); }
        result
    };
    result
}

pub struct Store {
    dir: PathBuf,
    _lock: fs::File,
}
impl Store {
    pub fn open() -> Result<Self> {
        let base=root()?;
        let dir=base.join("session-h7");
        if !dir.try_exists()? { private_dir(&dir)?; }
        plain(&dir)?;
        ensure!(dir.is_dir());
        let lock=dir.join("session.lock");
        if lock.try_exists()? { plain(&lock)?; }
        let file=fs::OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).open(lock)
            .context("Otra ventana está usando las preferencias de cuenta")?;
        Ok(Self {dir,_lock:file})
    }
    pub fn load(&self) -> Result<Option<Record>> {
        let p=self.dir.join("account.dpapi");
        if !p.try_exists()? { return Ok(None); }
        plain(&p)?;
        let mut buf=Zeroizing::new(Vec::new());
        fs::File::open(&p)?.take(8193).read_to_end(&mut buf)?;
        ensure!(buf.len()<=8192);
        let raw=crypt(&buf,false)?;
        Ok(Some(Record::parse(std::str::from_utf8(&raw)?)?))
    }
    pub fn clear(&self) -> Result<()> {
        let p=self.dir.join("account.dpapi");
        if p.try_exists()? { plain(&p)?; fs::remove_file(p)?; }
        Ok(())
    }
    pub fn write(&self,r:&Record) -> Result<()> {
        let raw=r.encode()?;
        let protected=crypt(raw.as_bytes(),true)?;
        let dest=self.dir.join("account.dpapi");
        if dest.try_exists()? { plain(&dest)?; }
        let mut nonce=[0u8;16];
        SystemRandom::new().fill(&mut nonce).map_err(|_|anyhow::anyhow!("Sin entropía"))?;
        let tmp=self.dir.join(format!("account-{}.tmp",identity::hex(&nonce)));
        let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let result=(|| -> Result<()> {f.write_all(&protected)?;f.sync_all()?;drop(f);fs::rename(&tmp,&dest)?;Ok(())})();
        if result.is_err() { let _=fs::remove_file(&tmp); }
        result
    }
}

pub fn sign(gid:&str,purpose:&str,secret:&str) -> Result<String> {
    ensure!(gid_ok(gid) && valid_hex(secret,64) && matches!(purpose,"ISSUE"|"RESUME"));
    let p=root()?.join(identity::hash(gid.as_bytes()));
    for d in ["","pki","pki/client"] { plain(&p.join(d))?; }
    let lock=p.join("prepare.lock");
    if lock.try_exists()? { plain(&lock)?; }
    let _guard=fs::OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).open(lock)?;
    for f in ["client.csr","pki/client/client.tpm","pki/client/client.crt","client-ca.crt"] {plain(&p.join(f))?;}
    ensure!(!p.join("pki/client/client.key").try_exists()?);
    identity::installed(&p)?;
    let (_,_,spki)=identity::review(&fs::read(p.join("client.csr"))?)?;
    let key=d16_tpm::Device::open(&fs::read_to_string(p.join("pki/client/client.tpm"))?,false)?;
    ensure!(key.spki()==spki,"El TPM no coincide con esta instalación");
    let message=Zeroizing::new(format!("FG-H7-{purpose}-1\n{secret}\n"));
    Ok(identity::hex(&key.sign_message(message.as_bytes())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fields_and_dpapi_roundtrip() {
        let r=Record{login:"demo@example.invalid".into(),gid:format!("FG-{}","1".repeat(32)),refresh:Zeroizing::new("2".repeat(64))};
        let plaintext=r.encode().unwrap();
        let encrypted=crypt(plaintext.as_bytes(),true).unwrap();
        assert!(!encrypted.windows(64).any(|x| x==r.refresh.as_bytes()));
        let decoded=crypt(&encrypted,false).unwrap();
        assert_eq!(Record::parse(std::str::from_utf8(&decoded).unwrap()).unwrap().refresh.as_str(),r.refresh.as_str());
        let mut broken=encrypted.to_vec();broken[0]^=1;
        assert!(crypt(&broken,false).is_err());
        assert!(Record::parse("FG-H7-1\nuser\nFG-../\nsecret").is_err());
        assert!(Record::parse("FG-H7-1\nuser\n\n").is_ok());
    }
}
