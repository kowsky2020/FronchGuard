#include <extdll.h>
#include <meta_api.h>
#include <dlfcn.h>
#include <cstring>
#include "fg_rehlds_bridge.h"

IRehldsServerStatic* g_RehldsSvs=nullptr;
namespace {
void* retained_engine=nullptr;
}

// Use the already mapped Linux engine; never load another engine into HLDS.
bool FG_AttachRehlds() {
    if (retained_engine) return g_RehldsSvs!=nullptr;
    const auto fn=g_engfuncs.pfnServerPrint;
    if (!fn) return false;
    // First resolve the known engine name. If the linker recorded the absolute
    // path instead, accept only the exact supported basename of a mapped
    // engine function. Neither lookup may load a new module.
    void* handle=dlopen("engine_i486.so",RTLD_NOW|RTLD_NOLOAD);
    if (!handle) {
        Dl_info mapped{};
        if (!dladdr(reinterpret_cast<const void*>(fn),&mapped) ||
            !mapped.dli_fname || !*mapped.dli_fname) return false;
        const char* basename=std::strrchr(mapped.dli_fname,'/');
        basename=basename ? basename+1 : mapped.dli_fname;
        if (std::strcmp(basename,"engine_i486.so")!=0) return false;
        handle=dlopen(mapped.dli_fname,RTLD_NOW|RTLD_NOLOAD);
        if (!handle) return false;
    }
    auto factory=reinterpret_cast<CreateInterfaceFn>(dlsym(handle,"CreateInterface"));
    int result=0;
    auto* api=factory ? reinterpret_cast<IRehldsApi*>(factory(VREHLDS_HLDS_API_VERSION,&result)) : nullptr;
    if (!api || api->GetMajorVersion()!=REHLDS_API_VERSION_MAJOR ||
        api->GetMinorVersion()<REHLDS_API_VERSION_MINOR) {
        dlclose(handle);
        return false;
    }
    auto* server=api->GetServerStatic();
    if (!server) {
        dlclose(handle);
        return false;
    }
    retained_engine=handle;
    g_RehldsSvs=server;
    return true;
}
