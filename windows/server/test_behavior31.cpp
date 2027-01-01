#ifdef NDEBUG
#error Assertions are mandatory
#endif
#include "fixture27.h"
#include <chrono>
#include <cstdio>

bool review(const char *s){return !std::strcmp(s,"REVIEW");}
int main(){
    FG_Behavior31 b;
    static_assert(sizeof(b)<2048,"per-slot bound");
    auto cmd=[&](int t,int ms,int keys,bool hit,double p,double y,double side,bool ground,double post){
        b.begin(ms,keys,side,0,0,ground,true);
        if(hit){b.direction(1,0,0);b.direction(0,1,0);}
        b.finish(t,p,y,hit,post,0,true);
    };
    for(int i=0;i<=1500;i++)cmd(10*i,12,0,false,0,0,0,true,0);
    assert(review(b.timing(15000)) && b.blocks==3);
    assert(!review(b.timing(21000)));
    b.interrupt();assert(!review(b.timing(15001)));
    b={};
    for(int i=0;i<5000;i++)cmd((i/3)*30,10,0,false,0,0,0,true,0);
    assert(!review(b.timing(49990)) && b.blocks>=9);
    cmd(60000,10,0,false,0,0,0,true,0);assert(b.last<0);
    b={};
    for(int i=0;i<16;i++){
        int t=100+i*300;
        cmd(t,10,0,false,0,0,0,true,0);
        cmd(t+10,10,1,true,0,0,0,true,0);
        cmd(t+20,10,0,false,0,0,0,true,0);
        for(int j=3;j<30;j++)cmd(t+j*10,10,0,false,0,0,0,true,0);
    }
    assert(review(b.taps.read(4900,12,90).state) && b.rays==16 && b.closeRays==16);
    assert(!review(b.taps.read(4900,12,90,false).state));
    assert(!review(b.taps.read(70000,12,90).state));
    b={};
    for(int i=0;i<32;i++)cmd(10+i*10,10,1,true,i%2?-1:0,0,0,true,i%2?0:1);
    assert(review(b.recoil.read(330,12,90).state) && b.closeRays==16);
    assert(!review(b.taps.read(330,12,90).state));
    for(int i=0;i<40;i++)cmd(340+i*10,10,1,true,0,0,0,true,1);
    assert(!review(b.recoil.read(740,12,90).state));
    cmd(750,10,1,true,NAN,0,0,true,0);assert(b.last<0);
    b={};
    for(int i=1;i<500;i++){
        int j=i%25;
        bool floor=j<3;
        int sign=(j/5)%2?1:-1;
        cmd(i*10,10,j==0?6:0,false,0,-sign*2,sign*100,floor,0);
    }
    for(auto w:{b.landing,b.duck,b.strafe})assert(review(w.read(5000,16,95).state));
    cmd(1,10,0,false,0,0,0,true,0);
    assert(!b.landing.read(5000,10,90).n);
    fg_discovery_auth_port=31001;
    g_engfuncs.pfnIndexOfEdict=player_index;g_engfuncs.pfnPEntityOfEntIndex=get_player;
    g_engfuncs.pfnGetPlayerUserId=userid;g_engfuncs.pfnServerPrint=serverprint;
    g_engfuncs.pfnClientPrintf=clientprint;g_engfuncs.pfnCmd_Argv=argv;
    g_engfuncs.pfnServerCommand=servercommand;g_RehldsSvs=&server;
    for(int i=1;i<=3;++i){players[i].free=TRUE;server.clients[i-1].slot=i;}
    FG_ServerActivate(nullptr,0,3);connect_player(1,11);connect_player(2,12);
    frame(100);auth[fg_queries[1].id]=2;frame(104);fg_aim_trace_ready=true;
    players[1].v.health=100;players[1].v.movetype=MOVETYPE_WALK;
    for(int i=0;i<400;i++){
        fg_command_frame_ms=104000+10*i;
        usercmd_t u{};u.msec=10;u.buttons=i%20==1;
        FG_CmdStart(&players[1],&u,0);
        if(u.buttons)FG_RecordAimTrace(&players[1],&players[2],1,0,0);
        FG_CmdEnd_Post(&players[1]);assert(u.msec==10 && u.buttons==(i%20==1));
    }
    FG_Status();bool found=false;
    for(auto &line:prints)if(line.find("slot=1 D28_tap=REVIEW:16/16")!=std::string::npos)found=true;
    assert(found && kicks.empty() && fg_sessions[1].aim_evidence.behavior.rays==20);
    input(2,false);assert(!fg_sessions[2].aim_evidence.behavior.rays);
    FG_ServerActivate(nullptr,0,3);assert(!fg_sessions[1].aim_evidence.behavior.rays);
    b={};
    auto start=std::chrono::steady_clock::now();
    for(int i=0;i<1000000;i++)cmd(i*8,8,i%32==1,i%32==1,0,i%90,0,true,0);
    auto us=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
    assert(b.rays==31250 && !review(b.timing(7999992)));
    std::printf("D28-D31 OK 1M %lld us %zu bytes per slot rays=%llu\n",(long long)us,sizeof(b),(unsigned long long)b.rays);
}
