#include "fg_behavior31.h"
#include "fg_snap27.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#ifdef NDEBUG
#error assertions required
#endif

// Fixed input replays for the exact observer headers compiled into the DSO.
int main(){
    unsigned checked=0;
    for(int dt:{5,8,10,15,20,25,32}){
        FG_Behavior31 b;
        FG_Snap27 s;
        for(int i=1;i<=20000;i++){
            const int t=i*dt;
            const bool attack=i%53<4;
            const bool trace=attack && i%3==0;
            const bool floor=i%75<20;
            const double yaw=std::remainder(i*.75,360.);
            const unsigned keys=unsigned(attack)|(i%75==16?2:0)|(i%59==23?4:0);
            b.begin(dt,keys,(i/12)%2?-180:180,0,0,floor,true);
            if(trace)b.direction(0,0,0);
            b.finish(t,0,yaw,trace,attack?1:0,0,true);
            s.observe(t,0,yaw,attack,trace);
            if(i%100==0){
                for(auto w:{b.taps,b.recoil,b.landing,b.duck,b.strafe})
                    assert(std::strcmp(w.read(t,10,90).state,"REVIEW"));
                assert(std::strcmp(s.status(t,true),"REVIEW"));
                assert(std::strcmp(b.timing(t),"REVIEW"));
                ++checked;
            }
        }
        assert(!b.rays);
        b.begin(10,1,0,0,0,true,true);
        b.finish(20000*dt+10,0,0,true,0,0,false);
        assert(!b.in.valid && b.last<0 && !b.kicked && b.fast==0);
    }
    std::printf("D27-31 neutral controls %u checks OK\n",checked);
}
