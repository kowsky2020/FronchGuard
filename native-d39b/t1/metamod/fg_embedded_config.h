#pragma once
#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
struct FG_EmbeddedConfig { char bind[32] = {}; bool enforce = false; unsigned auth_port = 0; };
// Exact small, administrator-owned config. No shell expansion or arbitrary paths.
inline bool FG_ParseEmbeddedConfig(const char *data, FG_EmbeddedConfig &out) {
    if (!data) return false;
    const char *nl = std::strchr(data, '\n');
    if (!nl || std::strncmp(data,"bind=",5)!=0 || nl-data<=5 || nl-data>=37) return false;
    FG_EmbeddedConfig candidate;
    std::memcpy(candidate.bind,data+5,static_cast<size_t>(nl-data-5));
    char *colon=std::strchr(candidate.bind,':');
    if (!colon || colon==candidate.bind || !colon[1]) return false;
    *colon='\0'; in_addr address{};
    if (inet_pton(AF_INET,candidate.bind,&address)!=1) return false;
    *colon=':';
    unsigned port=0;
    for (const char *p=colon+1;*p;++p) {
        if (*p<'0'||*p>'9'||port>6553) return false;
        port=port*10+static_cast<unsigned>(*p-'0');
        if (port>65535) return false;
    }
    if (!port) return false;
    candidate.auth_port=port;
    if (std::strcmp(nl+1,"enforce=0\n")==0) candidate.enforce=false;
    else if (std::strcmp(nl+1,"enforce=1\n")==0) candidate.enforce=true;
    else return false;
    out=candidate; return true;
}
inline bool FG_ReadEmbeddedConfig(const char *path, FG_EmbeddedConfig &out) {
    FILE *f=std::fopen(path,"rb"); if(!f) return false;
    char buf[128]{};
    const size_t n=std::fread(buf,1,sizeof(buf)-1,f);
    const bool ok=std::feof(f)&&!std::ferror(f)&&std::memchr(buf,0,n)==nullptr;
    std::fclose(f);
    return ok&&FG_ParseEmbeddedConfig(buf,out);
}
