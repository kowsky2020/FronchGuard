#ifdef NDEBUG
#error Tests require assertions
#endif
#include "fixture27.h"
#include <chrono>
#include <cstdio>

int main(){
    FG_Snap27 s;
    static_assert(sizeof(s)<=384,"bounded per player");
    for(int mode=0;mode<10;mode++){
        s={};
        for(int i=0;i<12;i++){
            long long t=1000+i*500;
            s.observe(t,0,179,false,false);
            s.observe(t+(mode==1?0:10),0,mode==2?-179:130,true,mode!=3);
            if(mode==4)s.interrupt();
            s.observe(t+(mode==5?100:20),mode==6?NAN:0,mode==7?140:179,mode==8,mode==9);
        }
        assert(s.returns==(mode==0?12:0));
        assert((std::string(s.status(7000,true))=="REVIEW")==(mode==0));
        assert(std::string(s.status(7000,false))=="UNAVAILABLE");
        assert(std::string(s.status(70000,true))=="INSUFFICIENT");
    }
    // A single legitimate flick, sparse repetitions and stale samples must not alert.
    s={};
    for(int i=0;i<15;i++){
        long long t=1000+500*i;
        s.observe(t,0,0,false,false);
        s.observe(t+8,0,45,true,i<3);
        s.observe(t+16,0,0,false,false);
        const bool review=std::string(s.status(t+16,true))=="REVIEW";
        assert(review==(i>=5 && i<=8));
    }
    s.observe(100,0,0,false,false);
    assert(!s.edges && !s.returns);
    for(int i=0;i<1000;i++){
        s.observe(200+i*8,0,i%2?45:0,true,true);
    }
    assert(!s.returns);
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
    connect_player(1,11);connect_player(2,12);
    frame(100);auth[fg_queries[1].id]=2;frame(104);
    fg_aim_trace_ready=true;
    players[1].v.health=100;players[1].v.movetype=MOVETYPE_WALK;
    for(int i=0;i<6;i++)for(int j=0;j<3;j++){
        fg_command_frame_ms=104000+250*i+8*j;
        usercmd_t cmd{};cmd.msec=8;cmd.buttons=j==1;cmd.viewangles[1]=j==1?35:0;
        unsigned char copy[sizeof(cmd)];std::memcpy(copy,&cmd,sizeof(cmd));
        FG_CmdStart(&players[1],&cmd,0);
        if(j==1)for(int k=0;k<3;k++)FG_RecordAimTrace(&players[1],&players[2]);
        FG_CmdEnd_Post(&players[1]);
        assert(!std::memcmp(copy,&cmd,sizeof(cmd)));
    }
    assert(fg_sessions[1].aim_evidence.snap.returns==6);
    assert(fg_sessions[2].aim_evidence.snap.edges==0);
    FG_Status();bool found=false;
    for(auto &line:prints)if(line.find("slot=1 snap27=REVIEW")!=std::string::npos)found=true;
    assert(found&&kicks.empty());input(2,false);
    disconnect_player(1);connect_player(1,21);
    assert(fg_sessions[1].aim_evidence.snap.edges==0);
    s={};
    const auto start=std::chrono::steady_clock::now();
    for(int i=0;i<1000000;i++){
        const bool press=i%32==1;
        s.observe(8LL*i,0,press?50:0,press,press);
    }
    const auto us=std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now()-start).count();
    assert(s.returns==31250);
    std::printf("D27 synthetic 1M commands %lld us, %zu bytes/slot, returns=%llu\n",
        (long long)us,sizeof(s),(unsigned long long)s.returns);
}
