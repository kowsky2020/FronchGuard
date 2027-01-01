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
    auto &v=fg_sessions[1].visibility35;
    meta.status=MRES_HANDLED;
    meta.orig_ret=&one;post(1,1);post(3,1);post(1,2);
    meta.orig_ret=&zero;post(1,2);
    meta.override_ret=&one;meta.status=MRES_OVERRIDE;post(1,2);
    meta.status=MRES_SUPERCEDE;meta.override_ret=&zero;post(1,2);
    meta.override_ret=nullptr;post(1,2);
    assert(v.included==2 && v.omitted==2 && v.unknown==1 && v.overrides==3);
    assert(!fg_sessions[2].visibility35.included && !fg_sessions[3].visibility35.included);
    FG_FrameSample35(-1);FG_FrameSample35(0);
    FG_FrameSample35(10000);FG_FrameSample35(30000);FG_FrameSample35(10000000);
    assert(fg_complete35.n==3 && fg_complete35.peak==9970000);
    assert(fg_complete35.over10==2 && fg_complete35.over20==1);
    FG_FrameSample35(10);assert(!fg_complete35.n);
    meta.status=MRES_IGNORED;
    meta.orig_ret=&one;
    auto start=std::chrono::steady_clock::now();
    for(int i=0;i<500000;i++){
        assert(!hidden(1,2));post(1,2);
        assert(!hidden(2,1));post(2,1);
    }
    auto us=std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now()-start).count();
    assert(v.included==500002 && fg_sessions[2].visibility35.included==500000);
    auth[a]=3;frame(106);assert(hidden(1,2) && !hidden(2,1));
    meta.status=MRES_SUPERCEDE;meta.override_ret=&zero;post(1,2);
    assert(v.omitted==3 && kicks.size()==1);
    disconnect_player(1);connect_player(1,21);
    assert(!v.included && !v.omitted && !v.overrides && !v.unknown);
    std::printf("D35 2 mock players 1M pre+post %lld us OK\n",(long long)us);
}
