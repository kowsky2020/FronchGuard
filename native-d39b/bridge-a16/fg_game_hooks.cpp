#include <extdll.h>
#include <meta_api.h>

#include <cstdio>
#include <time.h>
#include "fg_auth_link.h"
#include "fg_auth_abi.h"
#include "fg_player_link.h"
#include "fg_integrity_link.h"
#include "fg_resource_link.h"
#include "fg_shadow_gate.h"
#include "fg_enforce.h"
#include <cstdlib>
#include <arpa/inet.h>
#include <strings.h>
#include <usercmd.h>
#include "fg_rehlds_bridge.h"
#include "fg_gate_control.h"
#include "fg_command_audit.h"
#include "fg_command_validation.h"
#include "fg_detection_review.h"
#include "fg_movement_context.h"
#include "fg_aim_evidence.h"
#include "fg_evidence_correlation.h"

// Implemented in fg_aim_hooks.cpp (separate SDK hookchain headers).
bool FG_StartAimTrace();
void FG_StopAimTrace();
static bool fg_aim_trace_ready=false;

static long long FG_NowSeconds()
{
    struct timespec ts = {};

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;

    return static_cast<long long>(ts.tv_sec);
}

#include "visibility35.h"
#include "review37.h"
struct FG_Session
{
    FG_Visibility35 visibility35;
    FG_Review37 review37;
    bool active = false;
    int userid = 0;
    unsigned long long connection = 0;
    bool exempt = false;
    long long connected = -1;
    FG_ShadowGate shadow;
    FG_GateControl gate;
    FG_CommandAudit command_audit;
    FG_CommandValidation command_validation;
    FG_MovementContext movement_context;
    std::uint64_t hidden32=0,deferred32=0;
    FG_AimEvidence aim_evidence;
    long long kick_at=-1;
    bool enforce_eligible = false;
    bool kick_queued = false;
};

static FG_Session fg_sessions[33];
static unsigned long long fg_sequence = 0;
static unsigned long long fg_map_epoch = 0;
static FG_RetiredIds fg_retired;
static long long fg_last_retire=-1;

// Native Gate is mandatory in this LAB. The legacy cvar is compatibility-only.
static char fg_enforce_name[] = "fg_mm_enforce";
static char fg_enforce_default[] = "0";
static cvar_t fg_enforce_cvar = {fg_enforce_name, fg_enforce_default, 0, 0.0f, nullptr};
static bool FG_EnforceEnabled() {
    return true; // enforce=1 required at attach; runtime cvar cannot open the gate.
}
static unsigned fg_discovery_auth_port = 0;
static int fg_max_clients = 0;
static long long fg_last_scan = -1;
static bool fg_health_map_active=false;
static long long fg_command_frame_ms = -1;


static void FG_RetireSlot(int slot) {
    if(FG_Mapped(slot) && !fg_retired.retire(fg_queries[slot].id))
        g_engfuncs.pfnServerPrint("[FG-MM] FATAL: retirement queue full; gate closed; restart HLDS.\n");
    FG_PlayerReset(slot);
}
static void FG_ResetSessions()
{
    for(int slot=1;slot<=32;++slot) FG_RetireSlot(slot);

    fg_last_scan = -1;
    fg_command_frame_ms = -1;

    for (auto &session : fg_sessions)
        session = FG_Session{};
}

static int FG_Slot(edict_t *player)
{
    if (!player)
        return 0;

    const int slot = g_engfuncs.pfnIndexOfEdict(player);

    return (slot >= 1 && slot <= 32) ? slot : 0;
}


static bool FG_LiveExempt(const edict_t *p) {
    return p && (p->v.flags & (FL_FAKECLIENT | FL_PROXY))!=0;
}
static bool FG_Endpoint(int slot,edict_t *player,unsigned char (&ip)[4],unsigned &port) {
    if(!g_RehldsSvs || slot<1 || slot>g_RehldsSvs->GetMaxClients())return false;
    auto *cl=g_RehldsSvs->GetClient(slot-1);
    if(!cl || cl->GetEdict()!=player || !(cl->IsActive()||cl->IsSpawned()))return false;
    auto *chan=cl->GetNetChan();const auto *adr=chan?chan->GetRemoteAdr():nullptr;
    if(!adr || adr->type!=NA_IP)return false;
    std::memcpy(ip,adr->ip,4);port=ntohs(adr->port);return port!=0;
}
static void FG_RegisterPlayer(int slot,edict_t *player) {
    if(slot<1||slot>32||!player||player->free)return;
    auto &s=fg_sessions[slot];const int uid=g_engfuncs.pfnGetPlayerUserId(player);
    if(uid<=0)return;
    const bool exempt=FG_LiveExempt(player);
    if(s.active&&s.userid==uid&&s.exempt==exempt)return;
    FG_RetireSlot(slot);s=FG_Session{};
    s.active=true;s.userid=uid;s.exempt=exempt;s.connected=FG_NowSeconds();
    s.enforce_eligible=true;
    if(fg_sequence==ULLONG_MAX || !fg_map_epoch){fg_retired.fault=true;}
    else s.connection=++fg_sequence;
    if(!exempt&&!fg_retired.fault){
        char id[33]={};
        if(!FG_GateId(id,fg_map_epoch,s.connection)||!FG_PlayerMap(slot,id))fg_retired.fault=true;
    }
    char msg[256];
    std::snprintf(msg,sizeof(msg),"[FG-MM] PLAYER_ENTER slot=%d userid=%d connection=%llu epoch=%llu state=%s\n",slot,uid,s.connection,fg_map_epoch,exempt?"EXEMPT":"PENDING");
    g_engfuncs.pfnServerPrint(msg);
    if(!exempt)g_engfuncs.pfnClientPrintf(player,print_console,"[FG] Waiting for FronchGuard automatic authorization.\n");
}
static qboolean FG_ClientConnect(edict_t *player,const char *,const char *,char *) {
    const int slot=FG_Slot(player);
    if(slot){FG_RetireSlot(slot);fg_sessions[slot]=FG_Session{};}
    RETURN_META_VALUE(MRES_IGNORED,TRUE);
}
static void FG_ClientPutInServer(edict_t *player) {
    FG_RegisterPlayer(FG_Slot(player),player);
    RETURN_META(MRES_IGNORED);
}

static void FG_ClientDisconnect(edict_t *player)
{
    const int slot = FG_Slot(player);

    if (slot)
    {
        FG_RetireSlot(slot);
        auto &s = fg_sessions[slot];

        if (s.active)
        {
            char msg[256];

            std::snprintf(
                msg, sizeof(msg),
                "[FG-MM] PLAYER_DISCONNECT slot=%d "
                "userid=%d connection=%llu\n",
                slot, s.userid, s.connection
            );

            g_engfuncs.pfnServerPrint(msg);

            s = FG_Session{};
        }
    }

    RETURN_META(MRES_IGNORED);
}

static void FG_ServerActivate(
    edict_t *list, int count, int maxClients)
{
    FG_ResetSessions();
    FG_FrameSample35(-1);
    fg_health_map_active=true;
    if(fg_map_epoch==ULLONG_MAX) fg_retired.fault=true; else ++fg_map_epoch;

    fg_max_clients =
        maxClients > 32 ? 32 :
        (maxClients < 0 ? 0 : maxClients);


    char msg[128];

    std::snprintf(
        msg, sizeof(msg),
        "[FG-MM] MAP_ACTIVATED epoch=%llu maxclients=%d\n",
        fg_map_epoch, maxClients
    );

    g_engfuncs.pfnServerPrint(msg);
    fg_aim_trace_ready=FG_StartAimTrace();
    g_engfuncs.pfnServerPrint(fg_aim_trace_ready?"[FG-MM] LAB09-C trace observer READY\n":"[FG-MM] LAB09-C trace observer UNAVAILABLE\n");

    RETURN_META(MRES_IGNORED);
}

static void FG_ServerDeactivate()
{
    FG_StopAimTrace();fg_aim_trace_ready=false;
    fg_health_map_active=false;
    fg_auth_frame_health(0);
    FG_LinkReset();
    FG_ResetSessions();

    g_engfuncs.pfnServerPrint(
        "[FG-MM] MAP_DEACTIVATED sessions cleared\n"
    );

    RETURN_META(MRES_IGNORED);
}


// Recover active humans after a map transition even if a PutInServer callback
// was not delivered. Never construct an endpoint from client-controlled text.
static void FG_ScanClients() {
    if(!g_RehldsSvs)return;
    for(int slot=1;slot<=fg_max_clients&&slot<=g_RehldsSvs->GetMaxClients();++slot){
        auto &s=fg_sessions[slot];
        auto *player=g_engfuncs.pfnPEntityOfEntIndex(slot);
        auto *cl=g_RehldsSvs->GetClient(slot-1);
        if(!player||player->free||!cl||cl->GetEdict()!=player||
           !(cl->IsActive()||cl->IsSpawned()||cl->IsConnected())){
            if(s.active){FG_RetireSlot(slot);s=FG_Session{};}
            continue;
        }
        if(s.active&&s.userid!=g_engfuncs.pfnGetPlayerUserId(player)){FG_RetireSlot(slot);s=FG_Session{};}
        if(cl->IsActive()||cl->IsSpawned())FG_RegisterPlayer(slot,player);
    }
}
static bool FG_InputAllowed(edict_t *player) {
    if(!player||player->free)return false;
    if(FG_LiveExempt(player))return true;
    const int slot=FG_Slot(player);
    if(!slot||fg_retired.fault)return false;
    const auto &s=fg_sessions[slot];
    const long long now=FG_NowSeconds();
    return s.gate.seen>=0&&now>=s.gate.seen&&now-s.gate.seen<3&&FG_GateAllows(s.active,false,s.userid,g_engfuncs.pfnGetPlayerUserId(player),s.kick_queued,s.shadow.state);
}
#include "defense34.h"
#include "status35.h"
static void FG_ClientCommand(edict_t *player) {
    if(!player||player->free||FG_LiveExempt(player))RETURN_META(MRES_IGNORED);
    const char *cmd=g_engfuncs.pfnCmd_Argv(0);
    if(!cmd)RETURN_META(MRES_IGNORED);
    if(strcasecmp(cmd,"fg_pair")==0){
        const int slot=FG_Slot(player);
        if(FG_InputAllowed(player))g_engfuncs.pfnClientPrintf(player,print_console,"[FG] Already authorized (session only).\n");
        else if(slot&&fg_sessions[slot].active&&fg_sessions[slot].userid==g_engfuncs.pfnGetPlayerUserId(player)){
            auto &s=fg_sessions[slot];const long long now=FG_NowSeconds();
            // Request is informational only, never prints a stale code or starts Auth.
            if(!s.shadow.terminal&&now>=0&&s.gate.seen==now&&s.gate.print_due(now)){
                char msg[96];std::snprintf(msg,sizeof(msg),"[FG] Discovery v1 auth_port=%u code=%s\n",fg_discovery_auth_port,s.gate.code);
                g_engfuncs.pfnClientPrintf(player,print_console,msg);s.gate.last_print=now;
            } else g_engfuncs.pfnClientPrintf(player,print_console,"[FG] Waiting for Auth challenge.\n");
        }
        RETURN_META(MRES_SUPERCEDE);
    }
    if(!FG_InputAllowed(player)&&(strcasecmp(cmd,"jointeam")==0||strcasecmp(cmd,"joinclass")==0||strcasecmp(cmd,"menuselect")==0)){
        g_engfuncs.pfnClientPrintf(player,print_console,"[FG] Waiting for FronchGuard authorization.\n");
        RETURN_META(MRES_SUPERCEDE);
    }
    RETURN_META(MRES_IGNORED);
}
static void FG_CmdStart(const edict_t *player,const struct usercmd_s *cmd,unsigned int) {
    if(player&&cmd&&!FG_InputAllowed(const_cast<edict_t *>(player))){
        const int audit_slot=FG_Slot(const_cast<edict_t *>(player));
        if(audit_slot) {
            fg_sessions[audit_slot].command_validation.discontinuity();
            fg_sessions[audit_slot].movement_context.reset_interval();
            fg_sessions[audit_slot].aim_evidence.reset_interval();
        }
        // Same fields as the former Fakemeta CmdStart filter. GoldSrc passes a mutable usercmd.
        auto *uc=const_cast<usercmd_s *>(cmd);uc->buttons=0;uc->forwardmove=0;uc->sidemove=0;uc->upmove=0;uc->impulse=0;
        RETURN_META(MRES_HANDLED);
    }
    // Existing gate has already allowed this command. Keep observation separate
    // from authorization and skip engine-exempt clients. No command mutation.
    if(player&&cmd&&!FG_LiveExempt(player)) {
        const int slot=FG_Slot(const_cast<edict_t *>(player));
        if(slot) {
            fg_sessions[slot].command_audit.observe(
            cmd->viewangles[0],cmd->viewangles[1],cmd->viewangles[2],
            cmd->forwardmove,cmd->sidemove,cmd->upmove,cmd->msec,cmd->buttons);
            fg_sessions[slot].command_validation.observe(fg_command_frame_ms,cmd->msec,cmd->buttons,
                cmd->viewangles[0],cmd->viewangles[1],cmd->viewangles[2]);
            const auto &p=player->v;
            const bool alive=!player->free && p.deadflag==DEAD_NO && p.health>0;
            auto &aim=fg_sessions[slot].aim_evidence;
            aim.begin(cmd->viewangles[0],cmd->viewangles[1],(cmd->buttons&1)!=0,alive);
            aim.recoil.begin(aim.open&&aim.attack,p.punchangle[0],p.punchangle[1],p.punchangle[2]);
            const bool ground=alive && p.movetype==MOVETYPE_WALK &&
                (p.flags & FL_ONGROUND)!=0 && p.waterlevel<2;
            aim.behavior.begin(cmd->msec,cmd->buttons,cmd->sidemove,p.punchangle[0],p.punchangle[1],
                ground,aim.open && p.movetype==MOVETYPE_WALK && !p.fixangle && p.waterlevel<2);
            aim.jump.begin(aim.open,(cmd->buttons&2)!=0,ground);
            fg_sessions[slot].movement_context.observe(fg_command_frame_ms,p.origin[0],p.origin[1],
                alive,ground,fg_sessions[slot].command_validation);
        }
    }
    RETURN_META(MRES_IGNORED);
}
// Only the authorized player's own command context is observed.
void FG_RecordAimTrace(edict_t *attacker,edict_t *target,float x=0,float y=0,float z=0) {
    if(!fg_aim_trace_ready||!fg_health_map_active||!attacker||!target||attacker==target||
       attacker->free||target->free||FG_LiveExempt(attacker))return;
    const int slot=FG_Slot(attacker),other=FG_Slot(target);
    if(!slot||!other||slot>fg_max_clients||other>fg_max_clients||!FG_InputAllowed(attacker))return;
    if(g_engfuncs.pfnPEntityOfEntIndex(slot)!=attacker||g_engfuncs.pfnPEntityOfEntIndex(other)!=target)return;
    auto &aim=fg_sessions[slot].aim_evidence;
    aim.trace();
    if(aim.open && !FG_LiveExempt(target) && FG_InputAllowed(target))
        aim.behavior.humanHit=true;
    if(aim.open)aim.behavior.direction(x,y,z);
}
static void FG_CmdEnd_Post(const edict_t *player) {
    if(player&&!FG_LiveExempt(player)){
        auto *p=const_cast<edict_t *>(player);const int slot=FG_Slot(p);
        if(slot){
            auto &a=fg_sessions[slot].aim_evidence;
            if(!FG_InputAllowed(p))a.reset_interval();else {
                const auto &v=p->v;
                const bool alive=!p->free&&v.deadflag==DEAD_NO&&v.health>0;
                a.recoil.end(a.open&&alive,a.hit,v.punchangle[0],v.punchangle[1],v.punchangle[2]);
                a.jump.end(a.open&&alive);
                if(a.open && alive && fg_aim_trace_ready && v.movetype==MOVETYPE_WALK && !v.fixangle)
                    a.snap.observe(fg_command_frame_ms,a.pitch,a.yaw,a.attack,a.hit);
                else a.snap.interrupt();
                a.behavior.finish(fg_command_frame_ms,a.pitch,a.yaw,a.hit,v.punchangle[0],v.punchangle[1],
                    a.open && alive && v.movetype==MOVETYPE_WALK && !v.fixangle && v.waterlevel<2);
                a.end();
            }
        }
    }
    RETURN_META(MRES_IGNORED);
}
static void FG_GateTick(long long now) {
    if(now<0)return;
    if(now!=fg_last_retire){fg_last_retire=now;fg_retired.drain();}
    if(!fg_retired.ready())return;
    for(int slot=1;slot<=fg_max_clients;++slot){
        auto &s=fg_sessions[slot];
        if(!s.active||s.exempt||s.kick_queued||s.shadow.terminal||!FG_Mapped(slot)||!s.gate.begin(now))continue;
        // Never renew an initial challenge past the 45-second authorization deadline.
        if(!s.shadow.ever_bound&&(s.connected<0||now<s.connected||now-s.connected>=45))continue;
        auto *p=g_engfuncs.pfnPEntityOfEntIndex(slot);unsigned char ip[4]={};unsigned port=0;
        if(!p||p->free||FG_LiveExempt(p)||g_engfuncs.pfnGetPlayerUserId(p)!=s.userid||!FG_Endpoint(slot,p,ip,port)){s.gate.fail(-2);continue;}
        unsigned char out[33]={};const bool create=!s.shadow.ever_bound;
        int rc=fg_auth_gate_step(fg_queries[slot].id,32,ip,4,port,create?1:0,out,sizeof(out));
        if(rc!=0||!s.gate.accept(out,now,create)){s.gate.fail(rc?rc:-2);continue;}
        if(s.gate.print_due(now)){
            char msg[96];std::snprintf(msg,sizeof(msg),"[FG] Discovery v1 auth_port=%u code=%s\n",fg_discovery_auth_port,s.gate.code);
            g_engfuncs.pfnClientPrintf(p,print_console,msg);s.gate.last_print=now;
        }
    }
}

// No connection identifiers or credentials in link diagnostics.
static void FG_LogAuthLink(int slot,long long now) {
    const auto &q=fg_queries[slot];
    const auto &s=fg_sessions[slot];
    char diag[320];
    std::snprintf(diag,sizeof(diag),
        "[FG-MM] AUTH_LINK slot=%d seen_age=%lld queries_ok=%llu query_errors=%llu recovery_age=%lld busy=%llu busy_global=%llu errors_global=%llu\n",
        slot,q.seen>=0 && now>=q.seen ? now-q.seen : -1LL,
        q.accepted,q.errors,
        s.shadow.unavailable_since>=0 && now>=s.shadow.unavailable_since ? now-s.shadow.unavailable_since : -1LL,
        q.busy,fg_native_busy,fg_native_errors);
    g_engfuncs.pfnServerPrint(diag);
}

// Advance authorization policy from the Gate result, not the diagnostic snapshot.
static void FG_ShadowTick(long long now)
{
    for (int slot=1; slot<=fg_max_clients; ++slot)
    {
        auto &s=fg_sessions[slot];
        if (!s.active) continue;
        const char *previous=s.shadow.state;
        const char *next=s.shadow.step(s.exempt, now, s.connected,
            s.gate.state, s.gate.seen);
        if(fg_retired.fault&&!s.exempt) s.shadow.state=s.shadow.terminal="WOULD_KICK_AUTH_UNAVAILABLE";
        next=s.shadow.state;
        if (std::strcmp(previous,next)==0) continue;
        char msg[256];
        std::snprintf(msg,sizeof(msg),
            "[FG-MM] SHADOW slot=%d userid=%d connection=%llu decision=%s (policy only)\n",
            slot,s.userid,s.connection,next);
        g_engfuncs.pfnServerPrint(msg);
        if (!s.exempt) {
            FG_LogAuthLink(slot,now);
            if(std::strcmp(next,"WOULD_ALLOW_SESSION")==0&&std::strcmp(previous,"PENDING")==0){
                auto *p=g_engfuncs.pfnPEntityOfEntIndex(slot);
                if(p&&!p->free&&g_engfuncs.pfnGetPlayerUserId(p)==s.userid){
                    g_engfuncs.pfnClientPrintf(p,print_chat,"[FG] Authorized. Press M to choose team.\n");
                    g_engfuncs.pfnClientPrintf(p,print_console,"[FG] AUTHORIZED (session only, not game integrity).\n");
                }
            }
        }
    }
}

// Only the frame hook may enqueue kicks. Revalidate live userid and exemption.
static void FG_EnforceTick(long long now)
{
    const bool enabled=FG_EnforceEnabled();
    for (int slot=1; slot<=fg_max_clients; ++slot) {
        auto &s=fg_sessions[slot];
        if (!enabled) { s.enforce_eligible=false; continue; }
        if (now<0 || s.connected<0 || now<s.connected || !s.active || s.exempt ||
            !s.enforce_eligible || (s.kick_queued&&(s.kick_at<0||now-s.kick_at<8))) continue;
        const char *reason=FG_KickReason(s.shadow.state);
        if (!reason) continue;
        edict_t *player=g_engfuncs.pfnPEntityOfEntIndex(slot);
        if (!player || player->free) continue;
        const bool live_exempt=(player->v.flags & (FL_FAKECLIENT | FL_PROXY))!=0;
        if (!FG_CanKick(enabled,s.enforce_eligible,s.active,s.exempt,false,
                        s.userid,g_engfuncs.pfnGetPlayerUserId(player),live_exempt)) continue;
        // Use numeric userid and a fixed reason, never player-controlled strings.
        char cmd[128], msg[256];
        std::snprintf(cmd,sizeof(cmd),"kick #%d \"FronchGuard: %s\"\n",s.userid,reason);
        FG_RetireSlot(slot);
        s.kick_queued=true;s.kick_at=now;
        std::snprintf(msg,sizeof(msg),"[FG-MM] NATIVE_KICK_QUEUED slot=%d userid=%d connection=%llu reason=%s\n",
                      slot,s.userid,s.connection,reason);
        g_engfuncs.pfnServerPrint(msg);
        g_engfuncs.pfnServerCommand(cmd);
    }
}

static unsigned long long calls38=0,errors38=0;
static long long peak38=0,wall38=0;
static void FG_ReviewTick37(long long now){
    static long long previous=-1;
    if(now>=0 && previous>=0 && now>=previous && now-previous<1000)return;
    previous=now;
    timespec a{},b{};
    const bool ok=clock_gettime(CLOCK_MONOTONIC,&a)==0;
    for(int i=1;i<=fg_max_clients;i++){
        auto &s=fg_sessions[i];
        if(!s.active || s.exempt)continue;
        auto *pl=g_engfuncs.pfnPEntityOfEntIndex(i);
        auto &r=s.review37;
        if(now<0 || !fg_health_map_active || !pl || pl->free || !FG_InputAllowed(pl)){
            s.aim_evidence.behavior.d39={};r.invalidate(now);continue;
        }
        if(r.evaluate(s.aim_evidence.behavior.d36,now,fg_aim_trace_ready)){
            char msg[340];
            r.format(msg,sizeof msg,i,s.connection);
            if(!FG_Review37::journal(msg))++r.unsent;
        }
    }
    if(ok && clock_gettime(CLOCK_MONOTONIC,&b)==0){
        long long ns=(static_cast<long long>(b.tv_sec)-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec;
        if(ns>=0){++calls38;wall38=ns;if(ns>peak38)peak38=ns;}
        else ++errors38;
    }else ++errors38;
}
static void FG_StartFrame()
{
    // Reuse the existing frame clock read; no additional read per usercmd.
    struct timespec ts = {};
    const bool clock_ok=clock_gettime(CLOCK_MONOTONIC,&ts)==0;
    const long long now=clock_ok?static_cast<long long>(ts.tv_sec):-1;
    FG_FrameSample35(clock_ok?now*1000000+ts.tv_nsec/1000:-1);
    fg_command_frame_ms=clock_ok?now*1000+ts.tv_nsec/1000000:-1;
    if (now >= 0 && now != fg_last_scan) {
        fg_last_scan=now;FG_ScanClients();
    }
    FG_LinkTick(now);
    FG_GateTick(now);
    FG_PlayerTick(now); // diagnostic only; never grants input access
    FG_ShadowTick(now);
    FG_EnforceTick(now);
    FG_ReviewTick37(fg_command_frame_ms);
    // Atomic store only, after the enforcement path completed. Map and
    // retirement faults suppress readiness; the external lease is bounded.
    fg_auth_frame_health(fg_health_map_active && fg_max_clients>0 &&
        FG_EnforceEnabled() && !fg_retired.fault && now>0 &&
        static_cast<unsigned long long>(now)<=UINT_MAX ?
        static_cast<unsigned int>(now):0u);

    RETURN_META(MRES_IGNORED);
}

static void FG_Status()
{
    char link_msg[160];
    std::snprintf(link_msg, sizeof(link_msg), "[FG-MM] Native Auth link: %s (global, not player authorization)\n", FG_LinkStatus(FG_NowSeconds()));
    g_engfuncs.pfnServerPrint(link_msg);
    const auto &f36=fg_complete35;
    char stats36[220];
    std::snprintf(stats36,sizeof(stats36),"  D36_frames=%u span_us=%lld peak_us=%lld gt10ms=%u gt20ms=%u end_us=%lld\n",
        f36.n,f36.last-f36.start,f36.peak,f36.over10,f36.over20,f36.last);
    g_engfuncs.pfnServerPrint(stats36);
    std::snprintf(stats36,sizeof stats36,"  D37_peak_end_us=%lld\n",f36.peakAt);
    g_engfuncs.pfnServerPrint(stats36);
    std::snprintf(stats36,sizeof stats36,"  D38_ticks=%llu latest_ns=%lld peak_ns=%lld clock_errors=%llu\n",calls38,wall38,peak38,errors38);
    g_engfuncs.pfnServerPrint(stats36);
    char embedded_msg[160];
    const int auth_state=fg_auth_status();
    std::snprintf(embedded_msg, sizeof(embedded_msg), "[FG-MM] Embedded Auth status=%s (%d; in-process LAB)\n", auth_state==1?"RUNNING":auth_state==0?"STOPPED":"FAILED", auth_state);
    g_engfuncs.pfnServerPrint(embedded_msg);
    // Status command is read-only; only the frame hook advances policy.

    int humans = 0;
    int exempt = 0;

    g_engfuncs.pfnServerPrint(
        "\n=== FronchGuard Core 0.3.1f.2e.3b DYNAMIC SERVER TRUST LAB ===\n"
        "Auth integration: native Gate + C++/Rust snapshots (no internal UDP)\n"
    );

    g_engfuncs.pfnServerPrint("Mode: NATIVE ENFORCEMENT - LAB; mandatory; no AMXX fallback; legacy fg_mm_enforce cannot disable\n");
    for (int slot = 1; slot <= 32; ++slot)
    {
        const auto &s = fg_sessions[slot];

        if (!s.active)
            continue;

        if (s.exempt)
            ++exempt;
        else
            ++humans;

        const long long now = FG_NowSeconds();

        const long long seconds =
            (s.connected >= 0 && now >= s.connected)
            ? now - s.connected : -1;

        const char *integrity_status=s.exempt?"EXEMPT":FG_IntegrityStatus(slot,now);
        const char *resource_status=s.exempt?"EXEMPT":FG_ResourceStatus(slot,now);
        const char *loaded_status=nullptr;
        char msg[384];

        std::snprintf(
            msg, sizeof(msg),
            "slot=%d userid=%d connection=%llu "
            "state=%s connected=%llds auth_diag=%s native_diag=%s proof_diag=%s shadow=%s enforcement=%s integrity_diag=%s (connection snapshot)\n",
            slot, s.userid, s.connection,
            s.exempt ? "EXEMPT" : FG_InputAllowed(g_engfuncs.pfnPEntityOfEntIndex(slot)) ? "AUTHORIZED" : "RESTRICTED",
            static_cast<long long>(seconds),
            s.exempt ? "EXEMPT" : FG_PlayerStatus(slot, now),
            s.exempt ? "EXEMPT" : FG_NativeStatus(slot, now),
            s.exempt ? "EXEMPT" : FG_ProofStatus(slot, now),
            s.shadow.state,
            s.exempt ? "EXEMPT" : s.kick_queued ? "KICK_QUEUED" :
            (FG_EnforceEnabled() && s.enforce_eligible) ? "ARMED" : "SHADOW_ONLY",
            integrity_status
        );

        g_engfuncs.pfnServerPrint(msg);
        if (!s.exempt) {
            FG_LogAuthLink(slot,now);
            char gate_msg[256];std::snprintf(gate_msg,sizeof(gate_msg),"  slot=%d gate_diag=%s gate_seen_age=%lld gate_ok=%llu gate_busy=%llu gate_errors=%llu\n",slot,s.gate.state,s.gate.seen>=0&&now>=s.gate.seen?now-s.gate.seen:-1LL,s.gate.ok,s.gate.busy,s.gate.errors);
            g_engfuncs.pfnServerPrint(gate_msg);
        }
        char resource_msg[128];
        std::snprintf(resource_msg,sizeof(resource_msg),"  slot=%d resource_diag=%s (connection snapshot)\n",slot,resource_status);
        g_engfuncs.pfnServerPrint(resource_msg);
        // On-demand diagnostic only; no additional work in the frame loop.
        char loaded_msg[384];unsigned char loaded[16]={};
        if(s.exempt||!FG_Mapped(slot)){
            std::snprintf(loaded_msg,sizeof(loaded_msg),"  slot=%d rti_loaded_image=%s game_runtime=UNAVAILABLE\n",slot,s.exempt?"EXEMPT":"NO_MAPPING");
        }else{
            const int rc=fg_auth_loaded_snapshot(fg_queries[slot].id,32,loaded,sizeof(loaded));
            const char *const states[]={"NOT_BOUND","EXPIRED","NO_REPORT","UNAVAILABLE","UNAPPROVED","REPORTED_INCOMPLETE","REPORTED_DIFFERENT","REPORTED_MATCH","REPORTED_INCONSISTENT"};
            const char *status=rc==0?FG_Decode(loaded[0],states):nullptr;
            loaded_status=status;
            if(!status){std::snprintf(loaded_msg,sizeof(loaded_msg),"  slot=%d rti_loaded_image=WAITING rc=%d game_runtime=UNAVAILABLE\n",slot,rc);}
            else if(loaded[0]<=4){std::snprintf(loaded_msg,sizeof(loaded_msg),"  slot=%d rti_loaded_image=%s game_runtime=UNAVAILABLE\n",slot,status);}
            else{
                const auto count=[&](unsigned int i)->unsigned int{return (static_cast<unsigned int>(loaded[2+2*i])<<8)|loaded[3+2*i];};
                std::snprintf(loaded_msg,sizeof(loaded_msg),"  slot=%d rti_loaded_image=%s profile=%u expected=%u observed=%u matched=%u different=%u incomplete=%u absent=%u unexpected_core=%u game_runtime=UNAVAILABLE (connection snapshot; client assertion only)\n",slot,status,static_cast<unsigned int>(loaded[1]),count(0),count(1),count(2),count(3),count(4),count(5),count(6));
            }
        }
        g_engfuncs.pfnServerPrint(loaded_msg);
        if(!s.exempt) {
            const auto &a=s.command_audit;
            char audit_msg[320];
            std::snprintf(audit_msg,sizeof(audit_msg),
                "  slot=%d command_audit=OBSERVATION_ONLY commands=%llu attack_held=%llu jump_held=%llu zero_msec=%llu nonfinite_angles=%llu nonfinite_move=%llu\n",
                slot,static_cast<unsigned long long>(a.commands),static_cast<unsigned long long>(a.attack_held),
                static_cast<unsigned long long>(a.jump_held),static_cast<unsigned long long>(a.zero_msec),
                static_cast<unsigned long long>(a.nonfinite_angles),static_cast<unsigned long long>(a.nonfinite_move));
            g_engfuncs.pfnServerPrint(audit_msg);
            const auto &v=s.command_validation;
            char validation_msg[384];
            std::snprintf(validation_msg,sizeof(validation_msg),
                "  slot=%d command_validation=OBSERVATION_ONLY declared_ms=%llu attack_edges=%llu jump_edges=%llu same_frame_pairs=%llu max_frame_gap_ms=%llu breaks=%llu yaw_pairs=%llu max_yaw_delta=%.2f\n",
                slot,static_cast<unsigned long long>(v.declared_ms),static_cast<unsigned long long>(v.attack_edges),
                static_cast<unsigned long long>(v.jump_edges),static_cast<unsigned long long>(v.same_frame_pairs),
                static_cast<unsigned long long>(v.frame_gap_max_ms),static_cast<unsigned long long>(v.breaks),
                static_cast<unsigned long long>(v.yaw_pairs),v.max_yaw_delta);
            g_engfuncs.pfnServerPrint(validation_msg);
            char window_msg[256];
            std::snprintf(window_msg,sizeof(window_msg),
                "  slot=%d command_windows=%llu last_window_commands=%llu last_window_declared_ms=%llu last_window_elapsed_ms=%llu (frame clock; diagnostic only)\n",
                slot,static_cast<unsigned long long>(v.windows),static_cast<unsigned long long>(v.last_window_commands),
                static_cast<unsigned long long>(v.last_window_declared_ms),static_cast<unsigned long long>(v.last_window_elapsed_ms));
            g_engfuncs.pfnServerPrint(window_msg);
            const auto &t=v.timing;
            char timing_msg[512];
            std::snprintf(timing_msg,sizeof(timing_msg),
                "  slot=%d timing_audit=OBSERVATION_ONLY usable=%llu unusable=%llu blocks=%llu within_band=%llu above_band=%llu below_band=%llu pending=%llu discarded_partial=%llu\n",
                slot,static_cast<unsigned long long>(t.usable),static_cast<unsigned long long>(t.unusable),
                static_cast<unsigned long long>(t.blocks),static_cast<unsigned long long>(t.within),
                static_cast<unsigned long long>(t.above),static_cast<unsigned long long>(t.below),
                static_cast<unsigned long long>(t.pending),static_cast<unsigned long long>(t.discarded_partial_blocks));
            g_engfuncs.pfnServerPrint(timing_msg);
            const auto review=FG_EvaluateDetectionReview(a,t);
            char review_msg[320];
            std::snprintf(review_msg,sizeof(review_msg),
                "  slot=%d detection_review=%s input_review=%u timing_review=%u timing_available=%u (server observation; connection history; no sanctions)\n",
                slot,review.state,static_cast<unsigned>(review.input_review),
                static_cast<unsigned>(review.timing_review),static_cast<unsigned>(review.timing_available));
            g_engfuncs.pfnServerPrint(review_msg);
            const auto &m=s.movement_context.last;
            char move_msg[512];
            std::snprintf(move_msg,sizeof(move_msg),
                "  slot=%d movement_context=%s block=%llu elapsed_ms=%llu ground_ms=%llu contextual_ms=%llu unknown_ms=%llu samples=%llu max_gap_ms=%llu ground_path_units=%.2f contextual_path_units=%.2f timing_ratio_pct=%.2f (server sampled positions; not cheat evidence)\n",
                slot,!m.id?"WAITING":m.complete?"OBSERVED":"INCOMPLETE",
                static_cast<unsigned long long>(m.id),static_cast<unsigned long long>(m.elapsed),
                static_cast<unsigned long long>(m.ground_ms),static_cast<unsigned long long>(m.contextual_ms),
                static_cast<unsigned long long>(m.unknown_ms),static_cast<unsigned long long>(m.samples),
                static_cast<unsigned long long>(m.max_gap),m.ground_path,m.contextual_path,m.timing_ratio);
            g_engfuncs.pfnServerPrint(move_msg);
            const auto &aim=s.aim_evidence;
            FG_Status34(slot);
            FG_Status35(slot);
            const auto &snap=aim.snap;
            char snap_msg[256];
            std::snprintf(snap_msg,sizeof(snap_msg),
                "  slot=%d snap27=%s total_edges=%llu total_linked_jumps=%llu total_returns=%llu discarded=%llu observation_only\n",
                slot,snap.status(fg_command_frame_ms,fg_aim_trace_ready),
                (unsigned long long)snap.edges,(unsigned long long)snap.linked,
                (unsigned long long)snap.returns,(unsigned long long)snap.discarded);
            g_engfuncs.pfnServerPrint(snap_msg);
            const auto &b=aim.behavior;
            const auto now31=fg_command_frame_ms;
            const auto tap=b.taps.read(now31,12,90,fg_aim_trace_ready);
            const auto kick=b.recoil.read(now31,12,90);
            const auto hop=b.landing.read(now31,10,90);
            const auto duck=b.duck.read(now31,10,90);
            const auto turn=b.strafe.read(now31,16,95);
            const auto crouch=b.groundDuck.read(now31,12,95);
            char diagnostic[512];
            s.review37.format(diagnostic,500,slot,s.connection);
            std::strcat(diagnostic,"\n");
            g_engfuncs.pfnServerPrint(diagnostic);
            b.d39.report(diagnostic,sizeof(diagnostic),slot,now31,fg_aim_trace_ready);
            g_engfuncs.pfnServerPrint(diagnostic);
            b.d36.report(diagnostic,sizeof(diagnostic),slot,now31,fg_aim_trace_ready);
            g_engfuncs.pfnServerPrint(diagnostic);
            std::snprintf(diagnostic,sizeof(diagnostic),
                "  slot=%d D311_batch=%llu snap_grouped=%llu grouped_returns=%llu taps_untimed=%llu landings=%llu turns=%llu floor_duck=%s:%u/%u observation_only\n",
                slot,(unsigned long long)b.batched,(unsigned long long)aim.snap.grouped,
                (unsigned long long)aim.snap.grouped_returns,(unsigned long long)b.shortGrouped,
                (unsigned long long)b.landings,(unsigned long long)b.turns,crouch.state,crouch.yes,crouch.n);
            g_engfuncs.pfnServerPrint(diagnostic);
            std::snprintf(diagnostic,sizeof(diagnostic),
                "  slot=%d D28_tap=%s:%u/%u D29_counter=%s:%u/%u trace_close=%llu/%llu spread=UNDETERMINED D30_clock=%s blocks=%llu ratio=%.3f D31_jump=%s:%u/%u duck=%s:%u/%u turn=%s:%u/%u observation_only\n",
                slot,tap.state,tap.yes,tap.n,kick.state,kick.yes,kick.n,
                (unsigned long long)b.closeRays,(unsigned long long)b.rays,b.timing(now31),
                (unsigned long long)b.blocks,b.ratio,hop.state,hop.yes,hop.n,
                duck.state,duck.yes,duck.n,turn.state,turn.yes,turn.n);
            g_engfuncs.pfnServerPrint(diagnostic);
            char aim_msg[640];
            std::snprintf(aim_msg,sizeof(aim_msg),
                "  slot=%d aim_evidence=%s commands=%llu angle_pairs=%llu trace_events=%llu trace_in_command=%llu trace_outside_command=%llu trace_commands=%llu trace_commands_with_angle=%llu trace_commands_attack=%llu trace_commands_no_attack=%llu discarded_commands=%llu mean_angle_deg=%.3f mean_trace_angle_deg=%.3f (server TraceAttack callbacks; not damage confirmation or cheat verdict)\n",
                slot,!fg_aim_trace_ready?"UNAVAILABLE":aim.trace_commands_with_angle?"OBSERVED":"WAITING_FOR_LINKED_TRACES",
                static_cast<unsigned long long>(aim.commands),static_cast<unsigned long long>(aim.angle_pairs),
                static_cast<unsigned long long>(aim.trace_events),static_cast<unsigned long long>(aim.trace_in_command),
                static_cast<unsigned long long>(aim.trace_outside_command),static_cast<unsigned long long>(aim.trace_commands),
                static_cast<unsigned long long>(aim.trace_commands_with_angle),static_cast<unsigned long long>(aim.trace_commands_attack),
                static_cast<unsigned long long>(aim.trace_commands_no_attack),static_cast<unsigned long long>(aim.discarded_commands),
                aim.mean_angle(),aim.mean_trace_angle());
            g_engfuncs.pfnServerPrint(aim_msg);
            const auto &ep=aim.episodes;
            char attack_msg[512];
            std::snprintf(attack_msg,sizeof(attack_msg),
                "  slot=%d attack_context=%s completed=%llu with_trace=%llu without_trace=%llu first_command_trace=%llu later_command_trace=%llu held_commands=%llu interrupted=%llu left_censored=%llu active=%d (button episodes; not shot count or reaction time; no sanctions)\n",
                slot,!fg_aim_trace_ready?"UNAVAILABLE":ep.completed?"OBSERVED":"WAITING",
                static_cast<unsigned long long>(ep.completed),static_cast<unsigned long long>(ep.with_trace),
                static_cast<unsigned long long>(ep.without_trace),static_cast<unsigned long long>(ep.first_command_trace),
                static_cast<unsigned long long>(ep.later_command_trace),static_cast<unsigned long long>(ep.held_commands),
                static_cast<unsigned long long>(ep.interrupted),static_cast<unsigned long long>(ep.left_censored),ep.active?1:0);
            g_engfuncs.pfnServerPrint(attack_msg);
            const auto &rc=aim.recoil;
            char recoil_msg[512];
            std::snprintf(recoil_msg,sizeof(recoil_msg),
                "  slot=%d recoil_context=%s samples=%llu with_trace=%llu nonzero=%llu invalid=%llu interrupted=%llu mean_before_deg=%.3f mean_after_deg=%.3f (server recoil state; not weapon shots, client view, spread or cheat verdict)\n",
                slot,rc.samples?"OBSERVED":"WAITING",
                static_cast<unsigned long long>(rc.samples),static_cast<unsigned long long>(rc.with_trace),
                static_cast<unsigned long long>(rc.nonzero),static_cast<unsigned long long>(rc.invalid),
                static_cast<unsigned long long>(rc.interrupted),rc.mean_before(),rc.mean_after());
            g_engfuncs.pfnServerPrint(recoil_msg);
            const auto &jc=aim.jump;
            char jump_msg[512];
            std::snprintf(jump_msg,sizeof(jump_msg),
                "  slot=%d jump_context=%s completed=%llu ground_onset=%llu contextual_onset=%llu held_commands=%llu interrupted=%llu left_censored=%llu active=%d (button episodes; not successful jumps or cheat verdict)\n",
                slot,jc.completed?"OBSERVED":"WAITING",
                static_cast<unsigned long long>(jc.completed),static_cast<unsigned long long>(jc.ground_onset),
                static_cast<unsigned long long>(jc.contextual_onset),static_cast<unsigned long long>(jc.held_commands),
                static_cast<unsigned long long>(jc.interrupted),static_cast<unsigned long long>(jc.left_censored),jc.active?1:0);
            g_engfuncs.pfnServerPrint(jump_msg);
            const auto correlation=FG_CorrelateEvidence(integrity_status,loaded_status,resource_status,review);
            char correlation_msg[512];
            std::snprintf(correlation_msg,sizeof(correlation_msg),
                "  slot=%d evidence_correlation=%s client_difference_reported=%d client_reports_complete=%d server_review=%d server_review_available=%d game_runtime=UNAVAILABLE (connection summary; not independent corroboration; no sanctions)\n",
                slot,correlation.state,correlation.client_difference?1:0,correlation.client_reports_complete?1:0,
                correlation.server_review?1:0,correlation.server_review_available?1:0);
            g_engfuncs.pfnServerPrint(correlation_msg);
            if(t.blocks){
                char ratio_msg[320];
                std::snprintf(ratio_msg,sizeof(ratio_msg),
                    "  slot=%d timing_block_declared_ms=%llu timing_block_elapsed_ms=%llu ratio_pct=%.2f min_pct=%.2f max_pct=%.2f (LAB band 90-110; not cheat evidence)\n",
                    slot,static_cast<unsigned long long>(t.last_declared),static_cast<unsigned long long>(t.last_elapsed),
                    t.last_ratio,t.min_ratio,t.max_ratio);
                g_engfuncs.pfnServerPrint(ratio_msg);
            }
        }
    }

    char summary[160];

    std::snprintf(
        summary, sizeof(summary),
        "Humans: %d | Exempt: %d | Epoch: %llu\n\n",
        humans, exempt, fg_map_epoch
    );

    g_engfuncs.pfnServerPrint(summary);
    char retire_msg[128];std::snprintf(retire_msg,sizeof(retire_msg),"[FG-MM] retired_pending=%zu retirement_fault=%d\n",fg_retired.count,fg_retired.fault?1:0);g_engfuncs.pfnServerPrint(retire_msg);
}

void FG_RegisterCommands(bool enforce, unsigned auth_port)
{
    fg_discovery_auth_port=auth_port;
    fg_enforce_default[0]=enforce?'1':'0';
    g_engfuncs.pfnCVarRegister(&fg_enforce_cvar);
    static char command[] = "fg_mm_status";

    g_engfuncs.pfnAddServerCommand(
        command, FG_Status
    );
}


static void FG_GameShutdown()
{
    FG_StopAimTrace();fg_aim_trace_ready=false;
    FG_LinkReset();
    FG_ResetSessions();
    const int rc=fg_auth_stop();
    char msg[128];
    std::snprintf(msg,sizeof(msg),"[FG-MM] Embedded Auth shutdown rc=%d (0=joined)\n",rc);
    g_engfuncs.pfnServerPrint(msg);
    RETURN_META(MRES_IGNORED);
}


// New bridge: bind only named callbacks. Unspecified entries stay null.
namespace {
template<class Table> bool fg_accept_table(Table* out, int* version, int required) {
    if (!version || !out) return false;
    if (*version != required) {
        *version=required;
        return false;
    }
    *out=Table{};
    return true;
}
}
C_DLLEXPORT int GetEntityAPI2(DLL_FUNCTIONS* out, int* version) {
    if (!fg_accept_table(out,version,INTERFACE_VERSION)) return FALSE;
    out->pfnClientConnect=FG_ClientConnect;
    out->pfnClientDisconnect=FG_ClientDisconnect;
    out->pfnClientCommand=FG_ClientCommand;
    out->pfnServerDeactivate=FG_ServerDeactivate;
    out->pfnAddToFullPack=FG_Pack32;
    out->pfnCmdStart=FG_CmdStart;
    return TRUE;
}
C_DLLEXPORT int GetEntityAPI2_Post(DLL_FUNCTIONS* out, int* version) {
    if (!fg_accept_table(out,version,INTERFACE_VERSION)) return FALSE;
    out->pfnClientPutInServer=FG_ClientPutInServer;
    out->pfnServerActivate=FG_ServerActivate;
    out->pfnStartFrame=FG_StartFrame;
    out->pfnAddToFullPack=FG_Post35;
    out->pfnCmdEnd=FG_CmdEnd_Post;
    return TRUE;
}
C_DLLEXPORT int GetNewDLLFunctions(NEW_DLL_FUNCTIONS* out, int* version) {
    if (!fg_accept_table(out,version,NEW_DLL_FUNCTIONS_VERSION)) return FALSE;
    out->pfnGameShutdown=FG_GameShutdown;
    return TRUE;
}
C_DLLEXPORT int GetNewDLLFunctions_Post(NEW_DLL_FUNCTIONS* out, int* version) {
    return fg_accept_table(out,version,NEW_DLL_FUNCTIONS_VERSION) ? TRUE : FALSE;
}
