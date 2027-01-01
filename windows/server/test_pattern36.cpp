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
    FG_Pattern36::Window check;
    for(int i=1;i<=32;i++)check.add(i,i>16);
    assert(check.read(33,16,100).yes==16);
    check.add(0x80000001LL,false);
    assert(check.read(0x80000001LL,1,1).n==1 && !check.read(0x80000001LL,1,1).yes);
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
    fg_aim_trace_ready=true;
    auto &pl=players[1];
    pl.v.health=100;pl.v.movetype=MOVETYPE_WALK;pl.v.flags=FL_ONGROUND;
    auto &d=fg_sessions[1].aim_evidence.behavior.d36;
    long long now=105000;
    auto cmd=[&](int keys,float p,float y,int target=0,float punch=0){
        usercmd_t u{};u.buttons=keys;u.viewangles[0]=p;u.viewangles[1]=y;u.msec=10;
        pl.v.punchangle[0]=0;fg_command_frame_ms=now;
        FG_CmdStart(&pl,&u,0);
        if(target)FG_RecordAimTrace(&pl,&players[target],1,0,0);
        pl.v.punchangle[0]=punch;
        FG_CmdEnd_Post(&pl);now+=10;
    };
    auto seq=[&](int target,float y){
        for(int i=0;i<15;i++){
            for(int k=0;k<24;k++)cmd(0,0,0);
            cmd(1,0,y,target);cmd(0,0,0);
        }
        cmd(0,0,0);
    };
    seq(3,45);assert(!d.aim.read(now,8,50).yes);
    d={};seq(2,45);
    assert(d.aim.read(now,8,50).yes==15 && d.tap.read(now,12,90).yes==15);
    assert(!fg_sessions[2].aim_evidence.behavior.d36.tap.read(now,1,1).n);
    char msg[512];d.report(msg,sizeof msg,1,now,true);
    assert(std::string(msg).find("D36_aim=REVIEW")!=std::string::npos);
    d.report(msg,sizeof msg,1,now,false);assert(std::string(msg).find("tap=UNAVAILABLE")!=std::string::npos);
    d={};seq(2,2);assert(!d.aim.read(now,8,50).yes);
    for(int n=0;n<5;n++){
        for(int i=0;i<5;i++)cmd(1,-i,0,0,1);
        cmd(0,0,0);cmd(0,0,0);
    }
    assert(d.recoil.read(now,4,100).yes==5);
    for(int n=0;n<12;n++){
        pl.v.flags=0;for(int j=0;j<20;j++)cmd(0,0,0);
        pl.v.flags=FL_ONGROUND;cmd(2,0,0);cmd(0,0,0);
    }
    assert(d.hop.read(now,10,90).yes==12);
    assert(!d.hop.read(now+61000,1,1).n);
    d={};
    for(int i=0;i<30;i++){
        cmd(0,0,0);cmd(1,0,45,2);now-=10;cmd(0,0,0);
    }
    assert(d.grouped==30 && !d.aim.read(now,1,1).n);
    for(int batch=2;batch<=5;batch++){
        FG_Pattern36 x;
        for(int j=0;j<1200;j++){
            const int k=j%100;
            const bool held=k>=10 && k<16;
            x.observe({1+8*(j/batch)*batch,held?10.-k:0.,0.,held?1.:0.,0.,
                       (held?1u:0u)|(k==80?2u:0u),k<40 || k>=80,false});
        }
        assert(x.recoil.read(10000,4,100).yes==12);
        assert(x.hop.read(10000,10,90).yes==12);
        assert(!x.tap.read(10000,1,1).n);
    }
    d={};cmd(0,0,0);cmd(1,0,40,2);now+=100;cmd(0,0,0);cmd(0,0,0);
    assert(d.gaps==1 && !d.aim.read(now,1,1).n);
    d={};seq(2,45);assert(kicks.empty());
    disconnect_player(1);connect_player(1,21);
    assert(!d.tap.read(now,1,1).n && d.lastHit<0);
    puts("D36 2 slots, 4 patterns, gaps, batched, expiry, isolation, reuse OK");
}
