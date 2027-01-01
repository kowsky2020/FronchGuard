// Private native ABI smoke. No real game, Auth start, or network operation.
#include <extdll.h>
#include <meta_api.h>
#include <dlfcn.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cassert>

template<typename T> T symbol(void* module,const char* name) {
    dlerror();
    void* p=dlsym(module,name);
    if (const char* e=dlerror()) {
        std::fprintf(stderr,"Missing interface %s: %s\n",name,e);
        std::exit(2);
    }
    assert(p);
    return reinterpret_cast<T>(p);
}
template<typename Table,typename Callback>
void negotiate(Callback fn,int version,Table& table) {
    // A mismatched version must never modify the table.
    int bad=version+1;
    unsigned char before[sizeof(Table)];
    std::memset(&table,0xa5,sizeof(table));
    std::memcpy(before,&table,sizeof(table));
    assert(fn(&table,&bad)==FALSE && bad==version);
    assert(std::memcmp(before,&table,sizeof(table))==0);
    assert(fn(&table,nullptr)==FALSE);
    assert(fn(nullptr,&bad)==FALSE);
    assert(fn(&table,&version)==TRUE);
}
// On the x86 Linux ABI these tables consist of fixed-size function-pointer
// fields. Inspect their byte representation without dereferencing callbacks.
template<typename Table> unsigned populated(const Table& table) {
    static_assert(sizeof(void(*)())==sizeof(void*),"unexpected function pointer ABI");
    static_assert(sizeof(Table)%sizeof(void*)==0,"unexpected table layout");
    const auto* bytes=reinterpret_cast<const unsigned char*>(&table);
    unsigned count=0;
    for (size_t i=0;i<sizeof(Table);i+=sizeof(void*)) {
        bool nonzero=false;
        for (size_t j=0;j<sizeof(void*);++j) nonzero|=bytes[i+j]!=0;
        count+=nonzero;
    }
    return count;
}

int main(int argc,char** argv) {
    if(argc<2 || argc>3) return 2;
    const bool reject=argc==3 && std::strcmp(argv[2],"--reject-startup")==0;
    if(argc==3 && !reject) return 2;
    void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
    if(!h){std::fprintf(stderr,"dlopen failed: %s\n",dlerror());return 2;}
    auto query=symbol<META_QUERY_FN>(h,"Meta_Query");
    auto attach=symbol<META_ATTACH_FN>(h,"Meta_Attach");
    auto detach=symbol<META_DETACH_FN>(h,"Meta_Detach");
    auto engine=symbol<GIVE_ENGINE_FUNCTIONS_FN>(h,"GiveFnptrsToDll");
    auto pre=symbol<GETENTITYAPI2_FN>(h,"GetEntityAPI2");
    auto post=symbol<GETENTITYAPI2_FN>(h,"GetEntityAPI2_Post");
    auto newer=symbol<GETNEWDLLFUNCTIONS_FN>(h,"GetNewDLLFunctions");
    auto newer_post=symbol<GETNEWDLLFUNCTIONS_FN>(h,"GetNewDLLFunctions_Post");
    auto eng_pre=symbol<GET_ENGINE_FUNCTIONS_FN>(h,"GetEngineFunctions");
    auto eng_post=symbol<GET_ENGINE_FUNCTIONS_FN>(h,"GetEngineFunctions_Post");
    engine(nullptr,nullptr);
    if(reject){
        // This specifically exercises the intentional fail-closed branch.
        // All pointers are null: Auth must not start.
        attach(PT_STARTUP,nullptr,nullptr,nullptr);
        std::fputs("Startup unexpectedly returned\n",stderr);
        return 3;
    }
    mutil_funcs_t util{};
    plugin_info_t* info=nullptr;
    char version[]=META_INTERFACE_VERSION;
    assert(query(version,nullptr,&util)==FALSE);
    assert(query(version,&info,nullptr)==FALSE);
    assert(query(version,&info,&util)==TRUE && info);
    assert(std::strcmp(info->name,"FronchGuard Core LAB")==0);
    assert(info->loadable==PT_STARTUP && info->unloadable==PT_NEVER);
    assert(attach(PT_ANYTIME,nullptr,nullptr,nullptr)==FALSE);
    assert(detach(PT_ANYTIME,PNL_CMD_FORCED)==FALSE);

    DLL_FUNCTIONS a{},b{};
    negotiate(pre,INTERFACE_VERSION,a);negotiate(post,INTERFACE_VERSION,b);
    assert(populated(a)==6 && a.pfnClientConnect && a.pfnClientDisconnect &&
           a.pfnClientCommand && a.pfnServerDeactivate && a.pfnAddToFullPack && a.pfnCmdStart);
    assert(populated(b)==5 && b.pfnClientPutInServer && b.pfnServerActivate &&
           b.pfnStartFrame && b.pfnAddToFullPack && b.pfnCmdEnd);

    NEW_DLL_FUNCTIONS c{},d{};
    negotiate(newer,NEW_DLL_FUNCTIONS_VERSION,c);negotiate(newer_post,NEW_DLL_FUNCTIONS_VERSION,d);
    assert(populated(c)==1 && c.pfnGameShutdown);
    assert(populated(d)==0);

    enginefuncs_t e{},f{};
    negotiate(eng_pre,ENGINE_INTERFACE_VERSION,e);negotiate(eng_post,ENGINE_INTERFACE_VERSION,f);
    assert(populated(e)==0 && populated(f)==0);
    std::puts("A17 ACTUAL DSO: LOAD, 10 SYMBOLS, 6+5+1 HOOKS, VERSION REJECTION, HOT DETACH REFUSED OK");
    // Never attach or invoke runtime callbacks in this ABI probe.
    return 0;
}
