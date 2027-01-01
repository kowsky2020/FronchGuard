#include "fg_auth_abi.h"
// Only this bounded self-test is exported. The real ABI is DSO-local.
// Never opens sockets or starts threads; never stops a live runtime.
extern "C" __attribute__((visibility("default"))) int FG_EmbeddedAuthLabProbe() {
    if (fg_auth_status() != 0) return 1;
    if (fg_auth_start(nullptr, nullptr, nullptr) != -1) return 2;
    if (fg_auth_start_native(nullptr, nullptr, nullptr) != -1) return 8;
    if (fg_auth_status() != 0) return 3;
    if (fg_auth_stop() != 0 || fg_auth_stop() != 0) return 4;
    unsigned char out[6]={9,9,9,9,9,9};
    if(fg_auth_snapshot(nullptr,0,out,sizeof(out))!=-1)return 6;
    for(auto v:out)if(v!=0)return 7;
    return fg_auth_status() == 0 ? 0 : 5;
}
