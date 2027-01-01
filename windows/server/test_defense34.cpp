#ifdef NDEBUG
#error Tests require assertions
#endif
#include "fixture27.h"
#include <chrono>
#include <cstdio>
static bool hidden(int host,int target,int human=1){
    unsigned char pvs=171;
    int rc=FG_Pack32(nullptr,target,&players[target],&players[host],0,human,&pvs);
    assert(rc==0 && pvs==171);
    return meta.mres==MRES_SUPERCEDE;
}
int main(){
    fg_discovery_auth_port=31001;
    g_engfuncs.pfnIndexOfEdict=player_index;
    g_engfuncs.pfnPEntityOfEntIndex=get_player;
    g_engfuncs.pfnGetPlayerUserId=userid;
    g_engfuncs.pfnServerPrint=serverprint;
    g_engfuncs.pfnClientPrintf=clientprint;
    g_engfuncs.pfnCmd_Argv=argv;
    g_engfuncs.pfnServerCommand=servercommand;
    g_RehldsSvs=&server;
    for(int i=1;i<=3;i++){players[i].free=TRUE;server.clients[i-1].slot=i;}
    FG_ServerActivate(nullptr,0,3);
    connect_player(1,11);connect_player(2,12);connect_player(3,13,FL_FAKECLIENT);
    frame(100);
    assert(hidden(1,2) && hidden(2,1));
    assert(!hidden(1,1) && !hidden(3,1) && !hidden(1,2,0));
    std::string a=fg_queries[1].id,b=fg_queries[2].id;
    auth[a]=2;frame(104);
    assert(!hidden(1,2) && hidden(2,1));
    auth[b]=2;frame(105);
    assert(!hidden(1,2) && !hidden(2,1));
    auto start=std::chrono::steady_clock::now();
    for(int i=0;i<1000000;i++)assert(!hidden(1,2));
    auto us=std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now()-start).count();
    assert(fg_sessions[1].deferred32==1000002 && fg_sessions[1].hidden32==1);
    FG_Status();
    bool found=false;
    for(auto &line:prints)if(line.find("slot=1 D32_hidden=1 delegated=1000002 D33_runtime=UNAVAILABLE")!=std::string::npos)found=true;
    assert(found && kicks.empty());
    fake_now=109;assert(hidden(1,2));
    auth[a]=3;frame(110);
    assert(hidden(1,2) && !hidden(2,1) && kicks.size()==1);
    disconnect_player(1);connect_player(1,21);
    assert(!fg_sessions[1].hidden32 && !fg_sessions[1].deferred32 && hidden(1,2));
    std::printf("D32 pending, timeout, revocation, reuse OK. 1M mock calls %lld us\n",(long long)us);
}
