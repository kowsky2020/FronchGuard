#pragma once
#include <cstdio>
#include <cstring>
#include <cstddef>
#include <climits>
#include "fg_auth_abi.h"
// Main-thread only. IDs are identifiers, NOT challenges or secrets.
static inline bool FG_GateId(char (&out)[33], unsigned long long epoch, unsigned long long serial) {
    if(!epoch || !serial) return false;
    return std::snprintf(out,sizeof(out),"%016llx%016llx",epoch,serial)==32;
}
static inline bool FG_GateHex(const unsigned char *p) {
    for(unsigned i=0;i<32;++i) if(!((p[i]>='0'&&p[i]<='9')||(p[i]>='a'&&p[i]<='f'))) return false;
    return true;
}
struct FG_GateControl {
    long long attempt=-1, seen=-1, last_print=-1;
    unsigned long long ok=0,busy=0,errors=0;
    const char *state="UNKNOWN";
    char code[33]={};
    bool begin(long long now) {
        if(now<0 || (attempt>=0 && now<=attempt)) return false;
        attempt=now; return true;
    }
    void fail(int rc) { if(rc==-3) ++busy; else ++errors; }
    bool accept(const unsigned char (&out)[33],long long now,bool create) {
        if(now<0 || attempt!=now || (seen>=0 && now<=seen)) return false;
        if(out[0]<1||out[0]>4) return false;
        if(out[0]==1) {
            if(!create || !FG_GateHex(out+1)) return false;
            if(std::memcmp(code,out+1,32)!=0) last_print=-1;
            std::memcpy(code,out+1,32); code[32]=0;
        } else {
            for(unsigned i=1;i<33;++i) if(out[i]) return false;
            std::memset(code,0,sizeof(code));last_print=-1;
        }
        state=out[0]==2?"BOUND":out[0]==4?"EXPIRED":"NOT_BOUND";
        seen=now;++ok;return true;
    }
    bool print_due(long long now) const { return seen==now && code[0] && (last_print<0 || now-last_print>=3); }
};
// Retire the exact old ID, never a slot. A busy/failed revoke is retried with
// a bounded queue. No new leases while the queue is nonempty. Overflow is sticky.
struct FG_RetiredIds {
    static constexpr std::size_t capacity=128;
    char ids[capacity][33]={};
    std::size_t count=0;
    bool fault=false;
    bool retire(const char *id) {
        if(!id || !id[0]) return true;
        if(fg_auth_gate_revoke(id,32)==0) return true;
        for(std::size_t i=0;i<count;++i) if(std::strcmp(ids[i],id)==0)return true;
        if(count==capacity){fault=true;return false;}
        std::memcpy(ids[count++],id,33);return true;
    }
    void drain() {
        // At most 32 calls per second. Preserve entries not attempted or failed.
        const std::size_t n=count;std::size_t write=0;
        for(std::size_t i=0;i<n;++i) {
            if(i<32 && fg_auth_gate_revoke(ids[i],32)==0) continue;
            if(write!=i)std::memcpy(ids[write],ids[i],33);
            ++write;
        }
        count=write;
    }
    bool ready() const {return !fault && count==0;}
};
static inline bool FG_GateAllows(bool active,bool exempt,int expected_uid,int live_uid,
                                 bool kicking,const char *decision) {
    return exempt || (active && expected_uid>0 && expected_uid==live_uid && !kicking &&
                      decision && std::strcmp(decision,"WOULD_ALLOW_SESSION")==0);
}
