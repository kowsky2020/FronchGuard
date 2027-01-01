#include <extdll.h>
#include <meta_api.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "fg_rehlds_bridge.h"
#include "fg_auth_abi.h"
#include "fg_embedded_config.h"

void FG_RegisterCommands(bool enforce, unsigned auth_port);
enginefuncs_t g_engfuncs{};
globalvars_t* gpGlobals=nullptr;
meta_globals_t* gpMetaGlobals=nullptr;
gamedll_funcs_t* gpGamedllFuncs=nullptr;
mutil_funcs_t* gpMetaUtilFuncs=nullptr;

namespace {
plugin_info_t describe_fronchguard() {
    plugin_info_t info{};
    info.ifvers=META_INTERFACE_VERSION;
    info.name="FronchGuard Core LAB";
    info.version="0.3.1f.2e.3b-A16";
    info.date=__DATE__;
    info.author="FronchGuard";
    info.url="https://github.com/kowsky2020/FronchGuard";
    info.logtag="FRONCHGUARD";
    info.loadable=PT_STARTUP;
    info.unloadable=PT_NEVER;
    return info;
}
}
plugin_info_t Plugin_info=describe_fronchguard();

C_DLLEXPORT void WINAPI GiveFnptrsToDll(enginefuncs_t* engine,globalvars_t* globals) {
    g_engfuncs=engine ? *engine : enginefuncs_t{};
    gpGlobals=globals;
}

C_DLLEXPORT int Meta_Query(char*,plugin_info_t** info,mutil_funcs_t* util) {
    if (!info || !util) return FALSE;
    *info=&Plugin_info;
    gpMetaUtilFuncs=util;
    return TRUE;
}

// Dedicated LAB instance: fail closed when the loaded mandatory module cannot attach.
// Does not cover a missing/unloadable binary; external admission supervision is separate.
[[noreturn]] static void FG_StartupFatal(const char *reason) {
    std::fprintf(stderr,"[FG-MM] FATAL STARTUP: %s; stopping dedicated server.\n",reason);
    std::fflush(stderr);
    std::_Exit(EXIT_FAILURE);
}

C_DLLEXPORT int Meta_Attach(PLUG_LOADTIME when,META_FUNCTIONS* pFunctionTable,
    meta_globals_t* pMGlobals,gamedll_funcs_t* pGamedllFuncs)
{
    static bool attached_once=false;
    if (attached_once || when!=PT_STARTUP) return FALSE;
    // Initial attach failures must not leave this dedicated LAB accepting players.
    if (!pFunctionTable || !pMGlobals || !pGamedllFuncs ||
        !g_engfuncs.pfnGetGameDir || !g_engfuncs.pfnServerPrint ||
        !g_engfuncs.pfnCVarRegister || !g_engfuncs.pfnAddServerCommand ||
        !g_engfuncs.pfnIndexOfEdict || !g_engfuncs.pfnPEntityOfEntIndex || !g_engfuncs.pfnGetPlayerUserId ||
        !g_engfuncs.pfnClientPrintf || !g_engfuncs.pfnCmd_Argv || !g_engfuncs.pfnServerCommand ||
        !gpMetaUtilFuncs || !gpMetaUtilFuncs->pfnLogConsole || fg_auth_status()!=0)
        FG_StartupFatal("required interfaces unavailable");
    char game[4096] = {};
    g_engfuncs.pfnGetGameDir(game);
    if (!game[0] || !std::memchr(game,0,sizeof(game))) FG_StartupFatal("invalid game directory");
    char config[4200], pki[4200], approved[4200];
    std::snprintf(config,sizeof(config),"%s/addons/fronchguard/configs/fronchguard.cfg",game);
    std::snprintf(pki,sizeof(pki),"%s/addons/fronchguard/pki",game);
    std::snprintf(approved,sizeof(approved),"%s/addons/fronchguard/configs/approved-integrity.tsv",game);
    FG_EmbeddedConfig cfg;
    if (!FG_ReadEmbeddedConfig(config,cfg)) {
        FG_StartupFatal("invalid configuration");
    }
    if (!cfg.enforce) {
        FG_StartupFatal("mandatory enforcement disabled");
    }
    if (!FG_AttachRehlds() || !g_RehldsSvs) {
        FG_StartupFatal("ReHLDS API unavailable");
    }
    const int rc=fg_auth_start_native(cfg.bind,pki,approved);
    if (rc!=0 || fg_auth_status()!=1) {
        if (rc==0) (void)fg_auth_stop();
        FG_StartupFatal("embedded Auth failed");
    }
    gpMetaGlobals=pMGlobals;
    gpGamedllFuncs=pGamedllFuncs;
    attached_once=true;
    FG_RegisterCommands(cfg.enforce,cfg.auth_port);
    g_engfuncs.pfnServerPrint("[FG-MM] FronchGuard 0.3.1f.2e.3b DYNAMIC SERVER TRUST LAB loaded\n");
    g_engfuncs.pfnServerPrint("[FG-MM] Embedded Auth RUNNING (mTLS + native Gate ABI; no internal UDP); no external service required.\n");
    g_engfuncs.pfnServerPrint("[FG-MM] LAB native Gate enforcement mandatory; disable old AMXX Gate.\n");

    META_FUNCTIONS callbacks{};
    callbacks.pfnGetEntityAPI2=GetEntityAPI2;
    callbacks.pfnGetEntityAPI2_Post=GetEntityAPI2_Post;
    callbacks.pfnGetNewDLLFunctions=GetNewDLLFunctions;
    callbacks.pfnGetNewDLLFunctions_Post=GetNewDLLFunctions_Post;
    callbacks.pfnGetEngineFunctions=GetEngineFunctions;
    callbacks.pfnGetEngineFunctions_Post=GetEngineFunctions_Post;
    *pFunctionTable=callbacks;
    return TRUE;
}

C_DLLEXPORT int Meta_Detach(PLUG_LOADTIME,PL_UNLOAD_REASON) {
    // No hot unload/reload: engine commands and Rust TLS may retain references.
    if (g_engfuncs.pfnServerPrint)
        g_engfuncs.pfnServerPrint("[FG-MM] Hot detach refused; stop HLDS normally.\n");
    return FALSE;
}
