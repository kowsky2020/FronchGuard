// Exercise actual adapter code with a fake engine and a scripted Auth ABI.
// No live game, sockets, or process-memory access in this test.
#include <time.h>
static long long fake_now=100;
static int fake_clock_gettime(clockid_t, struct timespec *ts){ts->tv_sec=fake_now;ts->tv_nsec=0;return 0;}
#define clock_gettime fake_clock_gettime
#include "fg_game_hooks.cpp"
#undef clock_gettime
#include <cassert>
#include <map>
#include <limits>
#include <string>
#include <vector>
enginefuncs_t g_engfuncs{};
static meta_globals_t meta{};
static DLL_FUNCTIONS pre_hooks{},post_hooks{};
static NEW_DLL_FUNCTIONS shutdown_hooks{};
meta_globals_t *gpMetaGlobals=&meta;
IRehldsServerStatic *g_RehldsSvs=nullptr;
static edict_t players[33]{};
static int uids[33]{};
static const char *command="jointeam";
static std::vector<std::string> prints,kicks,revoked;
static std::map<std::string,int> auth;
static bool step_busy=false,revoke_busy=false,snapshot_busy=false;
static const char code[]="abcdef0123456789abcdef0123456789";
static int step_calls=0;
static int player_index(const edict_t *p){return static_cast<int>(p-players);}
static edict_t *get_player(int slot){return &players[slot];}
static int userid(edict_t *p){return uids[player_index(p)];}
static void serverprint(const char *p){prints.emplace_back(p);}
static void clientprint(edict_t *,PRINT_TYPE,const char *p){prints.emplace_back(p);}
static const char *argv(int){return command;}
static void servercommand(const char *p){kicks.emplace_back(p);}
struct TestChan:INetChan{
    netadr_t adr{};
    const netadr_t *GetRemoteAdr() override{return &adr;}
    sizebuf_t *GetMessageBuf() override{return nullptr;}
};
struct TestClient:IGameClient{
    int slot=0;bool live=false;TestChan chan;
    int GetId() override{return slot-1;}
    bool IsActive() override{return live;} void SetActive(bool x) override{live=x;}
    bool IsSpawned() override{return live;} void SetSpawned(bool x) override{live=x;}
    INetChan *GetNetChan() override{return &chan;}
    sizebuf_t *GetDatagram() override{return nullptr;}
    edict_t *GetEdict() override{return &players[slot];}
    USERID_t *GetNetworkUserID() override{return nullptr;}
    const char *GetName() override{return "test";}
    bool IsConnected() override{return live;}void SetConnected(bool x) override{live=x;}
    uint32 GetVoiceStream(int) override{return 0;}
    void SetLastVoiceTime(double) override{} double GetLastVoiceTime() override{return 0;}
    bool GetLoopback() override{return false;}
    usercmd_s *GetLastCmd() override{return nullptr;}
};
struct TestServer:IRehldsServerStatic{
    TestClient clients[3];
    int GetMaxClients() override{return 3;}bool IsLogActive() override{return false;}
    IGameClient *GetClient(int i) override{return i>=0&&i<3?&clients[i]:nullptr;}
    client_t *GetClient_t(int) override{return nullptr;}
    int GetIndexOfClient_t(client_t*) override{return -1;}
} server;
extern "C" int fg_auth_gate_step(const char *id,unsigned int n,const unsigned char *ip,unsigned int len,unsigned int port,unsigned int create,unsigned char *out,unsigned int size){
    assert(n==32&&len==4&&size==33&&port==27005&&ip[0]==192&&ip[3]==37);
    ++step_calls;std::memset(out,0,33);if(step_busy)return -3;
    auto &status=auth[std::string(id,n)];
    if(status==0&&create)status=1;
    out[0]=status==0?3:status;
    if(status==1){assert(create);std::memcpy(out+1,code,32);}return 0;
}
extern "C" int fg_auth_gate_revoke(const char *id,unsigned int n){assert(n==32);if(revoke_busy)return -3;std::string old(id,n);revoked.push_back(old);auth.erase(old);return 0;}
extern "C" int fg_auth_snapshot(const char *id,unsigned int n,unsigned char *out,unsigned int size){
    assert(size==6);std::memset(out,0,6);if(snapshot_busy)return -3;
    out[0]=3;if(!id){assert(n==0);return 0;}
    const bool bound=auth[std::string(id,n)]==2;
    const unsigned char values[]={3,static_cast<unsigned char>(bound?1:2),static_cast<unsigned char>(bound?6:5),1,static_cast<unsigned char>(bound?8:1),static_cast<unsigned char>(bound?6:1)};
    std::memcpy(out,values,6);return 0;
}
extern "C" int fg_auth_status(){return 1;}
extern "C" int fg_auth_stop(){return 0;}
static void connect_player(int slot,int uid,int flags=0){
    players[slot]=edict_t{};players[slot].v.flags=flags;uids[slot]=uid;
    auto &c=server.clients[slot-1];c.slot=slot;c.live=true;c.chan.adr.type=NA_IP;c.chan.adr.ip[0]=192;c.chan.adr.ip[1]=0;c.chan.adr.ip[2]=2;c.chan.adr.ip[3]=37;c.chan.adr.port=htons(27005);
    pre_hooks.pfnClientConnect(&players[slot],"test","ignored",nullptr);post_hooks.pfnClientPutInServer(&players[slot]);
}
static void disconnect_player(int slot){pre_hooks.pfnClientDisconnect(&players[slot]);server.clients[slot-1].live=false;players[slot].free=TRUE;}
static void frame(long long t){fake_now=t;post_hooks.pfnStartFrame();}
static void input(int slot,bool allowed){
    command="jointeam";pre_hooks.pfnClientCommand(&players[slot]);assert(meta.mres==(allowed?MRES_IGNORED:MRES_SUPERCEDE));
    command="menuselect";pre_hooks.pfnClientCommand(&players[slot]);assert(meta.mres==(allowed?MRES_IGNORED:MRES_SUPERCEDE));
    command="joinclass";pre_hooks.pfnClientCommand(&players[slot]);assert(meta.mres==(allowed?MRES_IGNORED:MRES_SUPERCEDE));
    usercmd_t uc{};uc.buttons=1;uc.forwardmove=100;uc.sidemove=12;uc.upmove=5;uc.impulse=100;
    pre_hooks.pfnCmdStart(&players[slot],&uc,0);
    assert(meta.mres==(allowed?MRES_IGNORED:MRES_HANDLED));
    assert(allowed?(uc.buttons==1&&uc.forwardmove==100&&uc.sidemove==12&&uc.upmove==5&&uc.impulse==100):(!uc.buttons&&!uc.forwardmove&&!uc.sidemove&&!uc.upmove&&!uc.impulse));
}
static int challenge_prints(){int n=0;for(const auto &s:prints)if(s.rfind("[FG] Discovery v1 auth_port=31001 code=",0)==0)++n;return n;}
int main(){
    int version=INTERFACE_VERSION;
    int newer=NEW_DLL_FUNCTIONS_VERSION;
    assert(GetEntityAPI2(&pre_hooks,&version)==TRUE);
    assert(GetEntityAPI2_Post(&post_hooks,&version)==TRUE);
    assert(GetNewDLLFunctions(&shutdown_hooks,&newer)==TRUE);
    assert(pre_hooks.pfnClientConnect==FG_ClientConnect &&
           pre_hooks.pfnClientDisconnect==FG_ClientDisconnect &&
           pre_hooks.pfnClientCommand==FG_ClientCommand &&
           pre_hooks.pfnServerDeactivate==FG_ServerDeactivate &&
           pre_hooks.pfnAddToFullPack==FG_Pack32 &&
           pre_hooks.pfnCmdStart==FG_CmdStart);
    assert(post_hooks.pfnClientPutInServer==FG_ClientPutInServer &&
           post_hooks.pfnServerActivate==FG_ServerActivate &&
           post_hooks.pfnStartFrame==FG_StartFrame &&
           post_hooks.pfnAddToFullPack==FG_Post35 &&
           post_hooks.pfnCmdEnd==FG_CmdEnd_Post);
    assert(shutdown_hooks.pfnGameShutdown==FG_GameShutdown);
    assert(!pre_hooks.pfnClientPutInServer && !post_hooks.pfnClientConnect);
    std::puts("A17 NAMED CALLBACK TABLE OK");
    fg_discovery_auth_port=31001;
    g_engfuncs.pfnIndexOfEdict=player_index;g_engfuncs.pfnPEntityOfEntIndex=get_player;g_engfuncs.pfnGetPlayerUserId=userid;
    g_engfuncs.pfnServerPrint=serverprint;g_engfuncs.pfnClientPrintf=clientprint;g_engfuncs.pfnCmd_Argv=argv;g_engfuncs.pfnServerCommand=servercommand;
    g_RehldsSvs=&server;for(int i=1;i<=3;++i){players[i].free=TRUE;server.clients[i-1].slot=i;}
    post_hooks.pfnServerActivate(nullptr,0,3);
    connect_player(1,11);connect_player(2,12);connect_player(3,13,FL_FAKECLIENT);
    std::string a=fg_queries[1].id,b=fg_queries[2].id;assert(a!=b&&a.size()==32&&b.size()==32&&!FG_Mapped(3));
    input(1,false);input(2,false);input(3,true);
    assert(fg_sessions[1].command_audit.commands==0&&fg_sessions[2].command_audit.commands==0&&fg_sessions[3].command_audit.commands==0);
    frame(100);assert(step_calls==2&&challenge_prints()==2);{int exact=0;for(const auto &msg:prints)if(msg==std::string("[FG] Discovery v1 auth_port=31001 code=")+code+"\n")++exact;assert(exact==2);}frame(100);assert(step_calls==2&&challenge_prints()==2);
    frame(101);assert(challenge_prints()==2);frame(103);assert(challenge_prints()==4);
    auth[a]=2;frame(104);input(1,true);input(2,false);assert(fg_sessions[1].shadow.ever_bound);assert(FG_PlayerStatus(1,104)==std::string("BOUND"));
    // Observation is per authorized human connection, not an enforcement decision.
    assert(fg_sessions[1].command_audit.commands==1&&fg_sessions[1].command_audit.attack_held==1);
    assert(fg_sessions[2].command_audit.commands==0&&fg_sessions[3].command_audit.commands==0);
    usercmd_t bad{};bad.msec=10;bad.buttons=2;bad.viewangles[0]=std::numeric_limits<float>::quiet_NaN();bad.sidemove=std::numeric_limits<float>::infinity();
    pre_hooks.pfnCmdStart(&players[1],&bad,0);
    const auto &audit=fg_sessions[1].command_audit;
    assert(audit.commands==2&&audit.nonfinite_angles==1&&audit.nonfinite_move==1&&audit.jump_held==1&&audit.zero_msec==1);
    assert(meta.mres==MRES_IGNORED&&std::isnan(bad.viewangles[0])&&std::isinf(bad.sidemove)&&kicks.empty());
    FG_Status();bool found=false;for(const auto &line:prints)if(line.find("slot=1 command_audit=OBSERVATION_ONLY commands=2")!=std::string::npos)found=true;assert(found);
    const auto &validation=fg_sessions[1].command_validation;
    assert(validation.declared_ms==10&&validation.jump_edges==1&&validation.attack_edges==0);
    assert(validation.same_frame_pairs==1&&validation.yaw_pairs==0);
    assert(fg_sessions[2].command_validation.declared_ms==0&&fg_sessions[3].command_validation.declared_ms==0);
    found=false;for(const auto &line:prints)if(line.find("slot=1 command_validation=OBSERVATION_ONLY declared_ms=10")!=std::string::npos)found=true;assert(found);
    // A read-only diagnostic is never a grant for a missing Gate response.
    step_busy=true;frame(105);input(1,true);frame(107);input(1,false);assert(kicks.empty());assert(validation.prev_ms==-1&&validation.breaks==1);
    step_busy=false;frame(108);input(1,true);assert(kicks.empty());
    // Explicit lease invalidation is terminal and revokes before kick.
    auth[a]=3;frame(109);input(1,false);assert(kicks.size()==1&&kicks.back().find("#11")!=std::string::npos&&!FG_Mapped(1));
    frame(110);assert(kicks.size()==1);
    // Slot reuse does not inherit authorization; old ID is never used again.
    disconnect_player(1);connect_player(1,21);std::string c=fg_queries[1].id;assert(c!=a&&c!=b);input(1,false);assert(fg_sessions[1].command_audit.commands==0&&fg_sessions[1].command_validation.declared_ms==0);frame(111);
    // Busy retirement holds the old ID; no new leases until it drains.
    revoke_busy=true;disconnect_player(1);assert(fg_retired.count==1&&!fg_retired.ready());connect_player(1,22);std::string d=fg_queries[1].id;assert(d!=c);int prior=step_calls;frame(112);assert(step_calls==prior);input(1,false);
    revoke_busy=false;frame(113);assert(fg_retired.ready()&&step_calls>prior&&auth.find(c)==auth.end());
    // Map reset retires both humans, keeps engine active and re-registers with new IDs.
    pre_hooks.pfnServerDeactivate();assert(!FG_Mapped(1)&&!FG_Mapped(2)&&auth.find(d)==auth.end()&&auth.find(b)==auth.end());
    post_hooks.pfnServerActivate(nullptr,0,3);frame(114);assert(FG_Mapped(1)&&FG_Mapped(2)&&fg_queries[1].id!=d&&fg_queries[2].id!=b);input(1,false);input(2,false);input(3,true);assert(fg_sessions[1].command_audit.commands==0&&fg_sessions[2].command_audit.commands==0&&fg_sessions[3].command_audit.commands==0);
    // 45 s deadline (no challenge renewal at deadline).
    frame(159);assert(kicks.size()==3&&kicks[1].find("#22")!=std::string::npos&&kicks[2].find("#12")!=std::string::npos);
    // Retry kick only with same live userid; stale userid cannot be kicked.
    uids[1]=99;frame(167);assert(kicks.size()==4&&kicks.back().find("#12")!=std::string::npos);
    // Bounded queue overflow is sticky and fail closed.
    FG_RetiredIds queue;revoke_busy=true;for(unsigned i=1;i<=128;++i){char id[33];assert(FG_GateId(id,9,i));assert(queue.retire(id));}char id[33];assert(FG_GateId(id,9,129));assert(!queue.retire(id)&&queue.fault&&!queue.ready());revoke_busy=false;for(int i=0;i<4;++i)queue.drain();assert(queue.count==0&&!queue.ready());
    // malformed replies must not refresh authorization or print a code
    FG_GateControl g;unsigned char malformed[33]={};assert(g.begin(1));malformed[0]=2;malformed[1]=1;assert(!g.accept(malformed,1,true)&&g.seen==-1);malformed[0]=1;assert(!g.accept(malformed,1,true)&&!g.code[0]);
    // Exercise the timing block through real hooks and a fresh session.
    pre_hooks.pfnServerDeactivate();post_hooks.pfnServerActivate(nullptr,0,3);kicks.clear();
    connect_player(1,31);frame(200);auth[fg_queries[1].id]=2;
    for(int sec=201;sec<=206;++sec){
        frame(sec);
        for(int j=0;j<10;++j){usercmd_t u{};u.msec=100;u.buttons=1;
            pre_hooks.pfnCmdStart(&players[1],&u,0);assert(meta.mres==MRES_IGNORED&&u.msec==100&&u.buttons==1);}
    }
    const auto &timing=fg_sessions[1].command_validation.timing;
    assert(timing.blocks==1&&timing.within==1&&timing.last_declared==5000&&timing.last_elapsed==5000);
    assert(fg_sessions[2].command_validation.timing.blocks==0&&fg_sessions[3].command_validation.timing.blocks==0);
    FG_Status();found=false;for(const auto &line:prints)if(line.find("slot=1 timing_audit=OBSERVATION_ONLY usable=5 unusable=0 blocks=1")!=std::string::npos)found=true;assert(found);
    assert(kicks.empty());disconnect_player(1);connect_player(1,32);
    assert(fg_sessions[1].command_validation.timing.blocks==0&&fg_sessions[1].command_validation.timing.usable==0);
    std::puts("TIMING AUDIT HOOK LAB OK: block, status, isolation, reconnect, no new kicks");
    std::puts("COMMAND VALIDATION HOOK LAB OK: frame clock, edges, isolated, reset, no policy changes");
    std::puts("COMMAND AUDIT HOOK LAB OK: authorized only, isolated, diagnostic only, no command mutation or new kicks");
    shutdown_hooks.pfnGameShutdown();
    assert(meta.mres==MRES_IGNORED);
    std::puts("NATIVE GATE HOOKS LAB OK: pending input/team restrictions, authorization, busy recovery, revocation, slot reuse, map reset, deadline, kick retry, bounded queue, malformed refusal");
}
bool FG_StartAimTrace(){return false;}
void FG_StopAimTrace(){}
extern "C" void fg_auth_frame_health(unsigned int){}
extern "C" int fg_auth_loaded_snapshot(const char*,unsigned int,unsigned char*,unsigned int){return -3;}

extern "C" int fg_auth_review_snapshot(const char*,unsigned int,unsigned char*,unsigned int){return -3;}
