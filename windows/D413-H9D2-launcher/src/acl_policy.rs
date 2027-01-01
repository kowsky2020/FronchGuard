//! Conservative DACL screening for the private staging pilot.
//! NOT a general Windows effective-access evaluator. Unsupported ACEs fail closed.
pub(crate) const SYSTEM: &str = "S-1-5-18";
pub(crate) const ADMIN: &str = "S-1-5-32-544";
pub(crate) const INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const GENERIC_ALL:u32=0x1000_0000;
const GENERIC_EXECUTE:u32=0x2000_0000;
const GENERIC_WRITE:u32=0x4000_0000;
const GENERIC_READ:u32=0x8000_0000;
const FILE_ALL_ACCESS:u32=0x001f_01ff;
const FILE_GENERIC_READ:u32=0x0012_0089;
const FILE_GENERIC_WRITE:u32=0x0012_0116;
const FILE_GENERIC_EXECUTE:u32=0x0012_00a0;
// File and directory mutation, deletion, security descriptor modification.
const MUTATE:u32=0x000d_0156;
const DELETE_CHILD:u32=0x40;
const DELETE:u32=0x0001_0000;
const WRITE_DAC:u32=0x0004_0000;
const WRITE_OWNER:u32=0x0008_0000;
const EXTRA_RIGHTS:u32=0x0300_0000; // ACCESS_SYSTEM_SECURITY / MAXIMUM_ALLOWED
const INHERIT_ONLY:u8=8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    DriveRoot, // create a sibling on C: is not permission to replace Program Files
    ProtectedObject,
    AdminOnly, // newly created pilot directory and inert file
}
#[derive(Debug)]
pub(crate) struct Ace {
    pub kind:u8,
    pub flags:u8,
    pub mask:u32,
    pub sid:String,
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error { Owner, NullOrMissingDacl, UnsupportedAce, UntrustedAccess, NotProtected, MissingAdminAccess, UnknownMask }

fn trusted(s:&str)->bool {matches!(s,SYSTEM|ADMIN|INSTALLER)}
fn mapped(mut m:u32)->u32 {
    if m&GENERIC_ALL!=0 {m|=FILE_ALL_ACCESS;}
    if m&GENERIC_READ!=0 {m|=FILE_GENERIC_READ;}
    if m&GENERIC_WRITE!=0 {m|=FILE_GENERIC_WRITE;}
    if m&GENERIC_EXECUTE!=0 {m|=FILE_GENERIC_EXECUTE;}
    m&!(GENERIC_ALL|GENERIC_READ|GENERIC_WRITE|GENERIC_EXECUTE)
}
pub(crate) fn check(owner:&str,present:bool,protected:bool,aces:&[Ace],scope:Scope)->Result<(),Error>{
    if !trusted(owner) || (scope==Scope::AdminOnly && !matches!(owner,SYSTEM|ADMIN)) {return Err(Error::Owner);}
    if !present{return Err(Error::NullOrMissingDacl);}
    if scope==Scope::AdminOnly && !protected{return Err(Error::NotProtected);}
    let mut sy=0;
    let mut ba=0;
    for ace in aces {
        if !matches!(ace.kind,0|1) {return Err(Error::UnsupportedAce);}
        let m=mapped(ace.mask);
        if m&!(FILE_ALL_ACCESS|EXTRA_RIGHTS)!=0 || m&EXTRA_RIGHTS!=0 {return Err(Error::UnknownMask);}
        // For the exact new stage, no denials, inherited-only permission
        // from a different principal, or access beyond admin/system.
        if scope==Scope::AdminOnly {
            if ace.kind!=0 || !matches!(ace.sid.as_str(),SYSTEM|ADMIN) {
                return Err(Error::UntrustedAccess);
            }
            if ace.flags&INHERIT_ONLY==0 {
                if ace.sid==SYSTEM{sy|=m;}else{ba|=m;}
            }
            continue;
        }
        if ace.kind==1 || ace.flags&INHERIT_ONLY!=0 {continue;}
        if trusted(&ace.sid){continue;}
        // At the volume root, creating an unrelated sibling is permitted by
        // default Windows ACLs. Neither deletion of children nor security
        // changes are permitted. For every protected descendant reject all
        // modification rights, regardless of any deny ACE.
        let forbidden=if scope==Scope::DriveRoot {
            DELETE_CHILD|DELETE|WRITE_DAC|WRITE_OWNER|0x100|0x10
        } else { MUTATE };
        if m&forbidden!=0{return Err(Error::UntrustedAccess);}
    }
    if scope==Scope::AdminOnly && (sy&FILE_ALL_ACCESS!=FILE_ALL_ACCESS || ba&FILE_ALL_ACCESS!=FILE_ALL_ACCESS) {
        return Err(Error::MissingAdminAccess);
    }
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    fn allow(s:&str,m:u32)->Ace{Ace{kind:0,flags:0,mask:m,sid:s.into()}}
    fn check_normal(a:&[Ace])->Result<(),Error>{check(ADMIN,true,false,a,Scope::ProtectedObject)}
    #[test] fn inherited_read_execute_and_creator_owner(){
        let mut co=allow("S-1-3-0",GENERIC_ALL);co.flags=INHERIT_ONLY;
        assert!(check_normal(&[allow(ADMIN,FILE_ALL_ACCESS),allow(SYSTEM,GENERIC_ALL),
            allow("S-1-5-32-545",GENERIC_READ|GENERIC_EXECUTE),co]).is_ok());
    }
    #[test] fn writers_are_rejected(){
        for m in [2,4,16,64,256,DELETE,WRITE_DAC,WRITE_OWNER,GENERIC_WRITE,GENERIC_ALL] {
            assert_eq!(check_normal(&[allow("S-1-5-11",m)]),Err(Error::UntrustedAccess),"{m:x}");
        }
    }
    #[test] fn owner_null_acl_object_ace_and_unknown_bits(){
        assert_eq!(check("S-1-5-21-1",true,false,&[],Scope::ProtectedObject),Err(Error::Owner));
        assert_eq!(check(ADMIN,false,false,&[],Scope::ProtectedObject),Err(Error::NullOrMissingDacl));
        let mut x=allow(ADMIN,GENERIC_ALL);x.kind=5;
        assert_eq!(check_normal(&[x]),Err(Error::UnsupportedAce));
        assert_eq!(check_normal(&[allow(ADMIN,0x0400_0000)]),Err(Error::UnknownMask));
    }
    #[test] fn root_does_not_allow_child_replacement(){
        assert!(check(SYSTEM,true,false,&[allow("S-1-5-11",4)],Scope::DriveRoot).is_ok());
        for m in [DELETE_CHILD,DELETE,WRITE_DAC,WRITE_OWNER,GENERIC_ALL]{
            assert_eq!(check(SYSTEM,true,false,&[allow("S-1-5-11",m)],Scope::DriveRoot),Err(Error::UntrustedAccess));
        }
    }
    #[test] fn isolated_stage_needs_protected_dacl_admin_and_system_only(){
        let ok=[allow(ADMIN,GENERIC_ALL),allow(SYSTEM,GENERIC_ALL)];
        assert!(check(ADMIN,true,true,&ok,Scope::AdminOnly).is_ok());
        assert_eq!(check(ADMIN,true,false,&ok,Scope::AdminOnly),Err(Error::NotProtected));
        assert_eq!(check(ADMIN,true,true,&[allow(ADMIN,GENERIC_ALL)],Scope::AdminOnly),Err(Error::MissingAdminAccess));
        assert_eq!(check(ADMIN,true,true,&[allow(ADMIN,GENERIC_ALL),allow(SYSTEM,GENERIC_ALL),
            allow("S-1-5-32-545",GENERIC_READ)],Scope::AdminOnly),Err(Error::UntrustedAccess));
    }
}
