// Single synchronous, typed read-only Auth snapshot per mapped slot per second.
// No socket, reply queue, engine call or blocking lock in the query path.
#pragma once
#include "fg_auth_link.h"
struct FG_PlayerQuery {
    char id[33]={};
    long long attempt=-1,seen=-1;
    const char *state="UNKNOWN",*native_state="UNKNOWN",*proof_state="UNKNOWN";
    const char *integrity_state="UNKNOWN",*resource_state="UNKNOWN";
    unsigned long long accepted=0, errors=0, busy=0;
};
static FG_PlayerQuery fg_queries[33];
static bool FG_ValidGateId(const char *id){
    if(!id||std::strlen(id)!=32)return false;
    for(int i=0;i<32;++i){const char c=id[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;}
    return true;
}
static void FG_PlayerReset(int slot){if(slot>=1&&slot<=32)fg_queries[slot]=FG_PlayerQuery{};}
static void FG_PlayerResetAll(){for(int i=1;i<=32;++i)FG_PlayerReset(i);}
static bool FG_PlayerMap(int slot,const char *id){
    if(slot<1||slot>32||!FG_ValidGateId(id))return false;
    auto &q=fg_queries[slot];
    if(q.id[0])return std::strcmp(q.id,id)==0;
    for(int i=1;i<=32;++i)if(i!=slot&&std::strcmp(fg_queries[i].id,id)==0)return false;
    std::memcpy(q.id,id,33);return true;
}
static bool FG_Mapped(int slot){return slot>=1&&slot<=32&&fg_queries[slot].id[0];}
static bool FG_QueryFresh(int slot,long long now,long long ttl=3){
    const auto &q=fg_queries[slot];return now>=0&&q.seen>=0&&now>=q.seen&&now-q.seen<ttl;
}
static const char *FG_PlayerStatus(int slot,long long now){
    if(!FG_Mapped(slot))return "NO_MAPPING";
    return FG_QueryFresh(slot,now)?fg_queries[slot].state:"AUTH_UNREACHABLE_OR_WAITING";
}
static const char *FG_NativeStatus(int slot,long long now){
    if(!FG_Mapped(slot))return "NO_MAPPING";
    return FG_QueryFresh(slot,now)?fg_queries[slot].native_state:"WAITING";
}
static const char *FG_ProofStatus(int slot,long long now){
    if(!FG_Mapped(slot))return "NO_MAPPING";
    return FG_QueryFresh(slot,now)?fg_queries[slot].proof_state:"WAITING";
}
static bool FG_AcceptSnapshot(FG_PlayerQuery &q,const unsigned char (&out)[6],long long now){
    const char *const player[]={"BOUND","NOT_BOUND","EXPIRED"};
    const char *const native[]={"NO_TLS","EXPIRED","NO_REPORT","NO_ENDPOINT","NO_MATCH","ENDPOINT_MATCH","AMBIGUOUS"};
    const char *const proof[]={"DISABLED"};
    const char *const integrity[]={"NOT_BOUND","EXPIRED","NO_REPORT","STALE","UNAVAILABLE","OBSERVED","UNAPPROVED","REPORTED_MATCH","REPORTED_DIFFERENT","REPORTED_INCOMPLETE"};
    const char *const resource[]={"NOT_BOUND","EXPIRED","NO_REPORT","SCANNING","UNAVAILABLE","OBSERVED","OBSERVED_DIFFERENT","INCOMPLETE"};
    if(!FG_GlobalCode(out[0]))return false;
    const char *p=FG_Decode(out[1],player),*n=FG_Decode(out[2],native),*pr=FG_Decode(out[3],proof),*i=FG_Decode(out[4],integrity),*r=FG_Decode(out[5],resource);
    if(!p||!n||!pr||!i||!r)return false;
    q.state=p;q.native_state=n;q.proof_state=pr;q.integrity_state=i;q.resource_state=r;q.seen=now;++q.accepted;return true;
}
static void FG_PlayerTick(long long now){
    if(now<0)return;
    for(int slot=1;slot<=32;++slot){
        auto &q=fg_queries[slot];if(!q.id[0]||q.attempt==now)continue;
        q.attempt=now;unsigned char out[6]={};
        int rc=fg_auth_snapshot(q.id,32,out,sizeof(out));
        if(rc==0&&FG_AcceptSnapshot(q,out,now))continue;
        if(rc==0)rc=-2;
        if(rc==-3)++q.busy;else ++q.errors;
        FG_CountNativeError(rc);
        // Do not refresh seen or turn a busy/error response into a negative authorization.
        // Existing freshness and bounded recovery policy handle missing observations.
    }
}
