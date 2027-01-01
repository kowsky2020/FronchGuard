// Lab-only differential test. Identical neutral input, different frame timestamps.
#include "fg_behavior31.h"
#include <cassert>
#include <cstdio>
#include <initializer_list>
int main(){
    // An overlong batch interrupts the pending burst. A subsequent
    // valid group must start from fresh context and count only once.
    FG_Evidence39 probe{};
    auto sample=[&](long long t,unsigned keys,double p,double kick){
        probe.observe({t,p,0,kick,0,keys,true,false});
    };
    sample(10,0,0,0);
    for(int i=0;i<17;i++)sample(20,1,-i,1);
    sample(30,0,0,0);
    sample(40,0,0,0);
    assert(!probe.compensation.n);
    for(int i=0;i<5;i++)sample(50,1,-i,1);
    sample(60,0,-5,0);
    sample(70,0,0,0);
    assert(probe.compensation.read(70,1,100).yes==1 && probe.compensation.n==1);
    for(int group : {1,2,3,4,5,-10,-25,-50,-100}){
        FG_Behavior31 b{};
        unsigned index=0;
        auto push=[&](unsigned keys,bool floor=true,double kick=0){
            // A negative value batches just one pair per N commands.
            const unsigned frame=group>0 ? index/group*group :
                index-(index%unsigned(-group)==1);
            ++index;
            const long long at=100+10*frame;
            b.begin(10,keys,0,0,0,floor,true);
            b.finish(at,0,0,false,kick,0,true);
        };
        for(int trial=0;trial<12;trial++){
            push(0);
            for(int i=0;i<60;i++)push(1,true,i%10==0?1:0);
            push(0);
            for(int i=0;i<30;i++)push(0,false);
            for(int i=0;i<10;i++)push(0);
        }
        // A ground cadence ends on takeoff. Exercise it in one uninterrupted block.
        for(int trial=0;trial<14;trial++){
            for(int i=0;i<10+trial%3;i++)push(4);
            for(int i=0;i<15;i++)push(0);
        }
        auto &e=b.d39;
        std::printf("%s=%d D36=%u/%u D39=%u/%u/%u\n",group>0?"group":"pair_every",
                    group>0?group:-group,b.d36.recoil.n,b.d36.hop.n,e.compensation.n,e.jump.n,e.duck.n);
        assert(b.d36.recoil.n==12 && b.d36.hop.n==12);
        assert(e.compensation.n==12 && e.jump.n==12 && e.ordered.n==12);
        if(group==1)assert(e.duck.n==12);
        if(group>1)assert(!e.duck.n);
        assert(!e.compensation.read(20000,1,100).yes && !e.jump.read(20000,1,100).yes);
    }
}
