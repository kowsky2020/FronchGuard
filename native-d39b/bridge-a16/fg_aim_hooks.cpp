#include <extdll.h>
#include <meta_api.h>

// Use the GameDLL public server API, not engine changes or client memory access.
// Keep these headers in this TU to avoid colliding with the ReHLDS hookchain templates.
#include <dlfcn.h>
#include <cmath>
#ifndef _vsnprintf
#define _vsnprintf vsnprintf
#define FG_LOCAL_VSNPRINTF
#endif
#include <cbase.h>
#include <basemonster.h>
#include <weapons.h>
#include <player.h>
#include <regamedll_api.h>
#ifdef FG_LOCAL_VSNPRINTF
#undef _vsnprintf
#undef FG_LOCAL_VSNPRINTF
#endif

extern void FG_RecordAimTrace(edict_t *,edict_t *,float,float,float);
static void *fg_aim_game_handle=nullptr;
static IReGameHookRegistry_CBasePlayer_TraceAttack *fg_aim_trace_registry=nullptr;

static void FG_TraceAttackObserve(IReGameHook_CBasePlayer_TraceAttack *chain,CBasePlayer *victim,
        entvars_t *attacker,float damage,Vector &direction,TraceResult *tr,int damage_type) {
    // Observe a trace invocation only. Friendly fire, armor and other rules may prevent damage.
    if((damage_type&DMG_BULLET)&&attacker&&tr&&tr->pHit&&std::isfinite(damage)&&damage>0)
        FG_RecordAimTrace(attacker->pContainingEntity,tr->pHit,direction.x,direction.y,direction.z);
    chain->callNext(victim,attacker,damage,direction,tr,damage_type);
}
bool FG_StartAimTrace() {
    if(fg_aim_trace_registry)return true;
    if(!gpMetaUtilFuncs||!gpMetaUtilFuncs->pfnGetGameInfo)return false;
    const char *path=gpMetaUtilFuncs->pfnGetGameInfo(PLID,GINFO_DLL_FULLPATH);
    if(!path||!*path)return false;
    void *handle=dlopen(path,RTLD_NOW|RTLD_NOLOAD);
    if(!handle)return false; // Never load a second GameDLL.
    auto factory=reinterpret_cast<CreateInterfaceFn>(dlsym(handle,"CreateInterface"));
    int rc=0;auto *api=factory?reinterpret_cast<IReGameApi *>(factory(VRE_GAMEDLL_API_VERSION,&rc)):nullptr;
    if(!api||api->GetMajorVersion()!=REGAMEDLL_API_VERSION_MAJOR||api->GetMinorVersion()<REGAMEDLL_API_VERSION_MINOR){dlclose(handle);return false;}
    auto *chains=api->GetHookchains();
    auto *registry=chains?chains->CBasePlayer_TraceAttack():nullptr;
    if(!registry){dlclose(handle);return false;}
    registry->registerHook(FG_TraceAttackObserve,HC_PRIORITY_DEFAULT);
    fg_aim_game_handle=handle;fg_aim_trace_registry=registry;return true;
}
void FG_StopAimTrace() {
    if(fg_aim_trace_registry)fg_aim_trace_registry->unregisterHook(FG_TraceAttackObserve);
    fg_aim_trace_registry=nullptr;
    if(fg_aim_game_handle)dlclose(fg_aim_game_handle);
    fg_aim_game_handle=nullptr;
}

// No engine-level callbacks are installed by this release.
namespace {
int fg_empty_engine_table(enginefuncs_t* out, int* version) {
    if (!out || !version) return FALSE;
    if (*version != ENGINE_INTERFACE_VERSION) {
        *version=ENGINE_INTERFACE_VERSION;
        return FALSE;
    }
    *out=enginefuncs_t{};
    return TRUE;
}
}
C_DLLEXPORT int GetEngineFunctions(enginefuncs_t* out,int* version) {
    return fg_empty_engine_table(out,version);
}
C_DLLEXPORT int GetEngineFunctions_Post(enginefuncs_t* out,int* version) {
    return fg_empty_engine_table(out,version);
}
