#pragma once
#include <cstdio>
// Included after FG_Window31. One complete frame of latency to exclude grouped input.
struct FG_Pattern36 {
    struct Sample {
        long long t=-1;
        double p=0,y=0,kp=0,ky=0;
        unsigned keys=0;
        bool floor=false,hit=false,shared=false;
        bool firing() const {return keys&1;}
    } pending,prev,origin;
    // Relative milliseconds plus one flag bit. Reset before an offset can wrap.
    struct Window {
        long long base=-1;
        std::uint32_t samples[16]{};
        unsigned n=0,next=0;
        void add(long long at,bool yes){
            if(base<0 || at<base || at-base>0x7fffffffLL){
                base=at;n=next=0;
            }
            samples[next]=static_cast<std::uint32_t>(at-base)|(yes?0x80000000u:0);
            next=(next+1)%16;
            if(n<16)++n;
        }
        FG_Window31::Summary read(long long now,unsigned minimum,unsigned percent,bool available=true) const {
            FG_Window31 full;
            for(unsigned i=0;i<n;i++)
                full.add(base+(samples[i]&0x7fffffffu),(samples[i]>>31)!=0);
            return full.read(now,minimum,percent,available);
        }
    };
    Window aim,tap,recoil,hop;
    long long air=-1,edge=-1,lastHit=-1;
    unsigned kicks=0,exact=0;
    unsigned long long grouped=0,gaps=0;
    bool linked=false,instant=false,large=false,timed=false;
    void interrupt(){
        pending=prev=origin={};
        air=edge=-1;
        kicks=exact=0;timed=false;
        linked=instant=large=false;
    }
    static double sq(double v){return v*v;}
    static double distance(const Sample &a,const Sample &b){
        return sq(a.p-b.p)+sq(std::remainder(a.y-b.y,360.));
    }
    void commit(const Sample &s){
        if(prev.t<0){prev=s;return;}
        if(s.firing() && !prev.firing()){
            edge=s.t;
            origin=prev;
            linked=s.hit;
            timed=!s.shared && !prev.shared;
            instant=true;
            large=distance(s,prev)>=400.;
            kicks=exact=0;
        }else if(s.firing() && edge>=0){
            instant=false;
            const double k=sq(prev.kp)+sq(prev.ky);
            if(k>=.25 && k<=100. && kicks<128){
                ++kicks;
                const double err=sq(s.p-prev.p+prev.kp)+sq(std::remainder(s.y-prev.y,360.)+prev.ky);
                exact+=err<.0025;
            }
        }else if(!s.firing() && edge>=0){
            const bool shortHit=instant && linked && s.t-edge<=25;
            if(timed && !s.shared && s.t>edge){
                if(linked)lastHit=s.t;
                tap.add(s.t,shortHit);
                aim.add(s.t,shortHit && large && !s.hit && distance(s,origin)<=2.25);
            }
            if(kicks>=3)recoil.add(s.t,exact*10>=kicks*9);
            edge=-1;
        }
        if(prev.floor && !s.floor)air=s.t;
        if(!prev.floor && s.floor){
            if(air>=0 && s.t-air>=120)
                hop.add(s.t,(s.keys&2) && !(prev.keys&2));
            air=-1;
        }
        prev=s;
    }
    void observe(const Sample &s){
        if(s.t<0 || !std::isfinite(s.p) || !std::isfinite(s.y) ||
           !std::isfinite(s.kp) || !std::isfinite(s.ky) || std::abs(s.p)>70 ||
           std::abs(s.y)>180){interrupt();return;}
        if(s.t<pending.t)*this=FG_Pattern36{};
        const bool shared=s.t==pending.t;
        if(shared){pending.shared=true;++grouped;}
        if(pending.t>=0){
            if(s.t-pending.t>50){interrupt();++gaps;}
            else commit(pending);
        }
        pending=s;
        pending.shared=shared;
    }
    void report(char *out,unsigned size,int slot,long long now,bool traces) const {
        const bool linkedRecent=traces && lastHit>0 && now>=lastHit && now-lastHit<60000;
        auto a=aim.read(now,8,50,linkedRecent),t=tap.read(now,12,90,linkedRecent);
        auto r=recoil.read(now,4,100),h=hop.read(now,10,90);
        std::snprintf(out,size,"  slot=%d D36_aim=%s:%u/%u tap=%s:%u/%u burst=%s:%u/%u hop=%s:%u/%u grouped=%llu gaps=%llu observation_only\n",
            slot,a.state,a.yes,a.n,t.state,t.yes,t.n,r.state,r.yes,r.n,h.state,h.yes,h.n,grouped,gaps);
    }
};
