// Exercise actual adapter code with a fake engine and a scripted Auth ABI.
// No live game, sockets, or process-memory access in this test.
#include <time.h>
static long long fake_now=100;
static int fake_clock_gettime(clockid_t, struct timespec *ts){ts->tv_sec=fake_now;ts->tv_nsec=0;return 0;}
#define clock_gettime fake_clock_gettime
#include "../metamod/dllapi.cpp"
#undef clock_gettime
#include <cassert>
#include <map>
#include <limits>
#include <string>
#include <vector>
enginefuncs_t g_engfuncs{};
static meta_globals_t meta{};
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
    auto &c=server.clients[slot-1];c.slot=slot;c.live=true;c.chan.adr.type=NA_IP;c.chan.adr.ip[0]=192;c.chan.adr.ip[1]=168;c.chan.adr.ip[2]=100;c.chan.adr.ip[3]=37;c.chan.adr.port=htons(27005);
    FG_ClientConnect(&players[slot],"test","ignored",nullptr);FG_ClientPutInServer(&players[slot]);
}
static void disconnect_player(int slot){FG_ClientDisconnect(&players[slot]);server.clients[slot-1].live=false;players[slot].free=TRUE;}
static void frame(long long t){fake_now=t;FG_StartFrame();}
static void input(int slot,bool allowed){
    command="jointeam";FG_ClientCommand(&players[slot]);assert(meta.mres==(allowed?MRES_IGNORED:MRES_SUPERCEDE));
    command="menuselect";FG_ClientCommand(&players[slot]);assert(meta.mres==(allowed?MRES_IGNORED:MRES_SUPERCEDE));
    command="joinclass";FG_ClientCommand(&players[slot]);assert(meta.mres==(allowed?MRES_IGNORED:MRES_SUPERCEDE));
    usercmd_t uc{};uc.buttons=1;uc.forwardmove=100;uc.sidemove=12;uc.upmove=5;uc.impulse=100;
    FG_CmdStart(&players[slot],&uc,0);
    assert(meta.mres==(allowed?MRES_IGNORED:MRES_HANDLED));
    assert(allowed?(uc.buttons==1&&uc.forwardmove==100&&uc.sidemove==12&&uc.upmove==5&&uc.impulse==100):(!uc.buttons&&!uc.forwardmove&&!uc.sidemove&&!uc.upmove&&!uc.impulse));
}
static int challenge_prints(){int n=0;for(const auto &s:prints)if(s.rfind("[FG] Discovery v1 auth_port=31001 code=",0)==0)++n;return n;}
bool FG_StartAimTrace(){return false;}
void FG_StopAimTrace(){}
extern "C" void fg_auth_frame_health(unsigned int){}
extern "C" int fg_auth_loaded_snapshot(const char*,unsigned int,unsigned char*,unsigned int){return -3;}

extern "C" int fg_auth_review_snapshot(const char*,unsigned int,unsigned char*,unsigned int){return -3;}
