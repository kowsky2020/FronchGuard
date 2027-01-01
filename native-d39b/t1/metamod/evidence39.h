#pragma once
// Additional observation only. Never consulted by the admission path.
struct FG_Evidence39 {
    using Sample=FG_Pattern36::Sample;
    using Window=FG_Pattern36::Window;
    Sample pending,prev,origin;
    Window snap,brief,compensation,jump,duck,ordered;
    unsigned batch=0;
    bool shotTimed=false,downTimed=false,lastTimed=false,periodTimed=false;
    long long shot=-1,air=-1,down=-1,lastDown=-1,lastHit=-1;
    int duration=-1,period=-1;
    unsigned impulses=0,aligned=0,airEdges=0;
    bool linked=false,large=false,clean=true;
    void cut(){
        prev=origin={};
        shot=air=down=lastDown=-1;
        duration=period=-1;
        impulses=aligned=airEdges=0;
        linked=large=false;clean=true;
    }
    void commit(const Sample& s){
        if(prev.t<0){prev=s;return;}
        if(s.firing() && !prev.firing()){
            shotTimed=!prev.shared;
            origin=prev;shot=s.t;linked=s.hit;
            large=FG_Pattern36::distance(s,prev)>=225.;
            impulses=aligned=0;
        }
        if(shot>=0){
            shotTimed &= !s.shared;
            linked|=s.hit && s.firing();
            const double energy=prev.kp*prev.kp+prev.ky*prev.ky;
            if(prev.firing() && energy>=.25 && energy<=100 && impulses<128){
                const double p=s.p-prev.p,y=std::remainder(s.y-prev.y,360.);
                const double error=(p+prev.kp)*(p+prev.kp)+(y+prev.ky)*(y+prev.ky);
                ++impulses;
                aligned+=error<=.01*energy && p*prev.kp+y*prev.ky<0;
            }
            if(!s.firing()){
                if(linked && shotTimed){
                    lastHit=s.t;
                    const bool shortShot=s.t-shot<=40;
                    brief.add(s.t,shortShot);
                    snap.add(s.t,shortShot && large && !s.hit && FG_Pattern36::distance(s,origin)<=1.);
                }
                if(impulses>=4)compensation.add(s.t,aligned*10>=impulses*9);
                shot=-1;
            }
        }
        const bool pressed=(s.keys&2) && !(prev.keys&2);
        if(prev.floor && !s.floor){air=s.t;airEdges=0;}
        if(!s.floor && pressed && airEdges<2)++airEdges;
        if(s.floor && !prev.floor && air>=0){
            if(s.t-air>=150 && s.t-air<=1500)jump.add(s.t,pressed && !airEdges);
            air=-1;
        }
        if(!s.floor){
            down=lastDown=-1;duration=period=-1;
        }else if((s.keys&4) && !(prev.keys&4)){
            down=s.t;downTimed=!s.shared && !prev.shared;
        }else if(!(s.keys&4) && down>=0){
            const auto width=s.t-down;
            const auto interval=down-lastDown;
            if(lastDown>=0 && interval>=80 && interval<=750 && width<=300){
                const bool precise=lastTimed && downTimed && !s.shared && !prev.shared;
                if(period>=0)ordered.add(s.t,false);
                if(period>=0 && precise && periodTimed)duck.add(s.t,std::abs(int(interval)-period)<=2 &&
                                          std::abs(int(width)-duration)<=2);
                periodTimed=precise;
                period=int(interval);duration=int(width);
            }else period=duration=-1;
            lastTimed=downTimed;lastDown=down;down=-1;
        }
        prev=s;
    }
    void observe(const Sample& s){
        if(s.t<0 || !std::isfinite(s.p) || !std::isfinite(s.y) ||
           !std::isfinite(s.kp) || !std::isfinite(s.ky) ||
           std::abs(s.p)>70 || std::abs(s.y)>180 || s.t<pending.t){
            *this={};return;
        }
        // Preserve engine order, never reconstruct sub-frame times.
        const bool shared=s.t==pending.t;
        if(shared){
            if(batch>=16){cut();clean=false;return;}
            ++batch;
            pending.shared=true;
        }else batch=1;
        if(pending.t>=0 && clean && s.t-pending.t<=50)commit(pending);
        else cut();
        pending=s;pending.shared=shared;clean=true;
    }
    void report(char* text,unsigned size,int slot,long long now,bool traces) const {
        const bool active=now>=pending.t && pending.t>=0 && now-pending.t<=500;
        const bool hits=active && traces && lastHit>=0 && now>=lastHit && now-lastHit<15000;
        auto a=snap.read(now,8,75,hits),b=brief.read(now,12,90,hits);
        auto r=compensation.read(now,4,100,active),j=jump.read(now,10,90,active),d=duck.read(now,12,95,active);
        auto cycles=ordered.read(now,1,100,active);
        std::snprintf(text,size,"  D39 slot=%d snap=%s:%u/%u brief=%s:%u/%u comp=%s:%u/%u jump=%s:%u/%u duck=%s:%u/%u observation_only\n  D39b slot=%d duck_ordered=%u\n",
            slot,a.state,a.yes,a.n,b.state,b.yes,b.n,r.state,r.yes,r.n,j.state,j.yes,j.n,d.state,d.yes,d.n,slot,cycles.n);
    }
};
