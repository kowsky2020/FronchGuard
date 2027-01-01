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
    int one=1,zero=0;
    auto post=[](int host,int target){
        unsigned char pvs=77;
        FG_Post35(nullptr,target,&players[target],&players[host],0,1,&pvs);
        assert(meta.mres==MRES_IGNORED && pvs==77);
    };
    for(int round=0;round<100;round++){
        for(int host:{1,2}){
            const int target=3-host;
            auto &v=fg_sessions[host].visibility35;
            assert(!hidden(host,target));
            meta.status=MRES_HANDLED;
            meta.orig_ret=&one;post(host,target);
            meta.status=MRES_SUPERCEDE;
            meta.override_ret=&zero;post(host,target);
            meta.override_ret=nullptr;post(host,target);
            assert(v.included==unsigned(round+1) && v.omitted==unsigned(round+1));
            assert(v.unknown==unsigned(round+1));
        }
    }
    auto &e=fg_sessions[1].aim_evidence.behavior.d39;
    e.jump.add(1,true);
    auth[a]=3;frame(106);
    assert(hidden(1,2) && !hidden(2,1));
    FG_ReviewTick37(50000);
    assert(!e.jump.n);
    std::puts("D39 pair 200 bidirectional include/omit/unknown + authorization loss OK");
}
