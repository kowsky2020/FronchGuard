#ifdef NDEBUG
#error Assertions required
#endif
#include "fixture27.h"
#include <cstdio>
#include <cstring>

int main(){
    FG_Behavior31 b;
    FG_Snap27 s;
    for(int i=0;i<20;i++){
        const long long t=1000+300*i;
        for(int k=1;k<10;k++){
            b.begin(30,0,0,0,0,true,true);
            b.finish(t-300+30*k,0,0,false,0,0,true);
        }
        for(int j=0;j<3;j++){
            const bool press=j==1;
            s.observe(t,0,press?45:0,press,press);
            b.begin(8,press,0,0,0,true,true);
            b.finish(t,0,0,press,0,0,true);
        }
    }
    assert(s.grouped==20 && s.grouped_returns==20 && !s.returns);
    assert(!std::strcmp(s.status(7000,true),"INSUFFICIENT"));
    assert(b.shortGrouped==20 && !b.taps.read(7000,1,90).n);
    for(int n=1;n<=5;n++){
        b={};
        for(int i=0;i<2500;i++){
            int j=i%100;
            bool ground=j<40;
            unsigned keys=(j==0?6u:0u)|(j>=10 && j<20?4u:0u);
            int sign=j/10%2?1:-1;
            b.begin(8,keys,sign*180,0,0,ground,true);
            b.finish(1000+8*n*(i/n),0,-sign*2,false,0,0,true);
        }
        assert(b.landings==24 && b.turns==125);
        assert(b.landing.read(21000,10,90).yes==16);
        assert(b.duck.read(21000,10,90).yes==16);
        assert(b.strafe.read(21000,16,95).yes==16);
        auto c=b.groundDuck.read(21000,12,95);
        assert(c.n==16 && c.yes==0);
    }
    b={};
    for(int i=0;i<200;i++){
        b.begin(8,i%10==2?4:0,0,0,0,true,true);
        b.finish(i*8,0,0,false,0,0,true);
    }
    assert(b.groundDuck.read(1600,12,95).yes==16);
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
    frame(100);auth[fg_queries[1].id]=2;auth[fg_queries[2].id]=2;frame(104);
    fg_aim_trace_ready=true;
    for(int i=1;i<=2;i++){
        players[i].v.health=100;players[i].v.movetype=MOVETYPE_WALK;
    }
    for(int j=0;j<480;j++){
        fg_command_frame_ms=104000+24*(j/3);
        for(int i=1;i<=2;i++){
            usercmd_t u{};u.msec=8;u.buttons=(j%30==1 && (i==1 || j<240));
            FG_CmdStart(&players[i],&u,0);
            if(u.buttons){
                FG_RecordAimTrace(&players[i],&players[i],1,0,0);
                for(int k=0;k<3;k++)FG_RecordAimTrace(&players[i],&players[3-i],1,0,0);
            }
            FG_CmdEnd_Post(&players[i]);
        }
    }
    for(int i=1;i<=2;i++){
        const auto &a=fg_sessions[i].aim_evidence;
        assert(a.behavior.rays==16u/i && a.trace_events==48u/i);
        assert(a.behavior.shortGrouped==16u/i && a.snap.edges==16u/i);
        assert(a.behavior.batched==320 && !a.snap.returns);
    }
    FG_Status();bool printed=false;
    for(const auto &line:prints)if(line.find("slot=2 D311_batch=320")!=std::string::npos)printed=true;
    assert(printed && kicks.empty());
    disconnect_player(1);connect_player(1,21);
    assert(!fg_sessions[1].aim_evidence.behavior.rays && fg_sessions[2].aim_evidence.behavior.rays==8);
    std::puts("D311 grouping, movement, two simulated players, trace isolation OK");
}
