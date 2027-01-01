#pragma once
#include <cmath>
#include <cstdint>

// Per connection. A TraceAttack callback is neither damage nor proof of aim assist.
// Command order survives batching. Only distinct frames provide timing evidence.
struct FG_Snap27 {
    struct Sample { long long at; bool returned; };
    Sample history[12]{};
    unsigned next=0;
    long long last=-1, last_edge=-1;
    double pitch=0, yaw=0, origin_p=0, origin_y=0;
    bool down=false, pending=false, candidate=false,shared=false;
    std::uint64_t grouped=0,grouped_returns=0;
    std::uint64_t edges=0, linked=0, returns=0, discarded=0;

    void interrupt() noexcept {
        if(pending) ++discarded;
        pending=candidate=down=false;
        last=-1;
    }
    // Expensive operations are restricted to linked edges and their next command.
    static double distance2(double p,double y,double q,double z) noexcept {
        double dy=std::remainder(y-z,360.);
        return (p-q)*(p-q)+dy*dy;
    }
    void observe(long long now,double p,double y,bool pressed,bool trace) noexcept {
        if(now<0 || !std::isfinite(p) || !std::isfinite(y) || std::abs(p)>70){
            interrupt();return;
        }
        if(now<last || now<last_edge){ *this=FG_Snap27{}; }
        if(last>=0 && now-last>40)interrupt();
        if(pending){
            const bool back=candidate && !pressed && !trace &&
                distance2(p,y,origin_p,origin_y)<=2.25;
            ++edges;
            if(candidate)++linked;
            if(shared || now==last){
                ++grouped;
                if(back)++grouped_returns;
            }else{
                history[next]={last,back};
                next=(next+1)%12;
                if(back)++returns;
            }
            pending=candidate=false;
        }
        if(last>=0 && !down && pressed && (last_edge<0 || now-last_edge>=200)){
            pending=true;
            shared=now==last;
            candidate=trace && distance2(p,y,pitch,yaw)>=400.;
            origin_p=pitch;origin_y=yaw;last_edge=now;
        }
        pitch=p;yaw=y;last=now;down=pressed;
    }
    const char *status(long long now,bool ready) const noexcept {
        if(!ready || now<0)return "UNAVAILABLE";
        unsigned total=0,hits=0;
        for(const auto &s:history){
            if(s.at>0 && now>=s.at && now-s.at<=60000){++total;hits+=s.returned;}
        }
        if(total<6)return "INSUFFICIENT";
        return hits>=3 && hits*3>=total ? "REVIEW" : "OBSERVED";
    }
};
