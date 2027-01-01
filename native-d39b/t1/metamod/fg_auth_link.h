// In-process read-only diagnostic link; no UDP, no engine callbacks.
#pragma once
#include "fg_auth_abi.h"
#include <cstddef>
#include <cstring>
static_assert(sizeof(unsigned int)==4,"ABI requires 32-bit unsigned int");
static unsigned long long fg_native_busy=0, fg_native_errors=0;
static long long fg_link_attempt=-1, fg_link_seen=-1;
static const char *fg_link_state="UNKNOWN";
template<std::size_t N> static const char *FG_Decode(unsigned char code,const char *const (&states)[N]){
    return code>=1 && code<=N ? states[code-1] : nullptr;
}
static const char *FG_GlobalCode(unsigned char code){
    const char *const states[]={"IDLE","TLS_UNBOUND","TLS_BOUND","TLS_EXPIRED"};
    return FG_Decode(code,states);
}
static void FG_CountNativeError(int rc){if(rc==-3)++fg_native_busy;else ++fg_native_errors;}
static void FG_LinkReset(){fg_link_attempt=fg_link_seen=-1;fg_link_state="UNKNOWN";}
static void FG_LinkTick(long long now){
    if(now<0||now==fg_link_attempt)return;
    fg_link_attempt=now;
    unsigned char out[6]={};
    const int rc=fg_auth_snapshot(nullptr,0,out,sizeof(out));
    if(rc!=0){FG_CountNativeError(rc);return;}
    const char *state=FG_GlobalCode(out[0]);
    if(!state||out[1]||out[2]||out[3]||out[4]||out[5]){FG_CountNativeError(-2);return;}
    fg_link_state=state;fg_link_seen=now;
}
static const char *FG_LinkStatus(long long now){
    return now<0||fg_link_seen<0||now<fg_link_seen||now-fg_link_seen>=3 ? "UNREACHABLE_OR_WAITING" : fg_link_state;
}
