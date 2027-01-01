#pragma once
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>

// Recompute from bounded D36 histories. No hooks into input, admission or damage.
struct FG_Review37 {
    struct Counts { unsigned n=0,yes=0; long long latest=-1; };
    struct Result {
        Counts values[4];
        unsigned mask=0,eligible=0,families=0;
        const char *state="INSUFFICIENT";
    };
    long long last=-1,after=-1,emitted=-1;
    unsigned events=0,unsent=0;
    Result result;
    static Counts read(const FG_Pattern36::Window &w,long long now,long long after){
        Counts r;
        for(unsigned i=0;i<w.n;i++){
            const auto at=w.base+(w.samples[i]&0x7fffffffu);
            if(at<=after || at<=0 || at>now || now-at>=60000)continue;
            ++r.n;
            if(w.samples[i]>>31){++r.yes;if(at>r.latest)r.latest=at;}
        }
        return r;
    }
    void invalidate(long long now){
        result={};last=-1;
        if(now>=0)after=now;
    }
    bool evaluate(const FG_Pattern36 &p,long long now,bool traces){
        if(now<0 || (last>=0 && (now<last || now-last>2500))){
            invalidate(now);return false;
        }
        if(last>=0 && now-last<1000)return false;
        last=now;result={};
        if(p.pending.t<0 || now<p.pending.t || now-p.pending.t>500)return false;
        const FG_Pattern36::Window *windows[]={&p.aim,&p.tap,&p.recoil,&p.hop};
        constexpr unsigned minimum[]={8,12,4,10};
        constexpr unsigned percent[]={50,90,100,90};
        unsigned fresh=0;
        for(unsigned i=0;i<4;i++){
            if(i<2 && (!traces || p.lastHit<=after || p.lastHit<=0 ||
                now<p.lastHit || now-p.lastHit>=15000))continue;
            auto &c=result.values[i];
            c=read(*windows[i],now,after);
            if(c.n<minimum[i])continue;
            result.eligible|=1u<<i;
            if(c.latest<0 || now-c.latest>=15000 || c.yes*100<c.n*percent[i])continue;
            result.mask|=1u<<i;
            if(c.latest>emitted)fresh|=1u<<i;
        }
        // Aim and tap use the same attack edge. They count once.
        const auto groups=[](unsigned m){return unsigned(!!(m&3))+!!(m&4)+!!(m&8);};
        result.families=groups(result.mask);
        result.state=result.families>=2?"REVIEW":result.families?"ISOLATED":
                     result.eligible?"OBSERVED":"INSUFFICIENT";
        if(groups(fresh)<2 || (emitted>=0 && now-emitted<60000))return false;
        ++events;emitted=now;return true;
    }
    void format(char *buf,unsigned len,int slot,unsigned long long conn) const {
        const auto *c=result.values;
        std::snprintf(buf,len,"D37 slot=%d conn=%llu at=%lld state=%s mask=%u eligible=%u groups=%u aim=%u/%u tap=%u/%u burst=%u/%u hop=%u/%u events=%u unsent=%u observation_only",
            slot,conn,last,result.state,result.mask,result.eligible,result.families,
            c[0].yes,c[0].n,c[1].yes,c[1].n,c[2].yes,c[2].n,c[3].yes,c[3].n,events,unsent);
    }
    // One local nonblocking datagram only on a new review. No names or client IDs.
    static bool journal(const char *line){
        char payload[420];
        int n=std::snprintf(payload,sizeof payload,"<14>fg-review37: %s",line);
        if(n<=0 || unsigned(n)>=sizeof payload)return false;
        int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
        if(fd<0)return false;
        sockaddr_un addr{};addr.sun_family=AF_UNIX;
        std::strcpy(addr.sun_path,"/dev/log");
        const auto sent=sendto(fd,payload,n,MSG_DONTWAIT|MSG_NOSIGNAL,
                               reinterpret_cast<sockaddr*>(&addr),sizeof addr);
        close(fd);return sent==n;
    }
};
