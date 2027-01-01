#include "fg_behavior31.h"
#include <cassert>
#include <cstring>
#include <limits>
#include <initializer_list>
int main(){
    FG_Window31 ref;
    FG_Pattern36::Window compact;
    for(int i=0;i<500;i++){
        long long now=5000000000LL+157*i;
        ref.add(now,i%3!=0);compact.add(now,i%3!=0);
        for(int delay:{0,59000,60000}){
            auto x=ref.read(now+delay,10,75),y=compact.read(now+delay,10,75);
            assert(x.n==y.n && x.yes==y.yes && !std::strcmp(x.state,y.state));
        }
    }
    FG_Behavior31 b;
    long long t=100;
    auto push=[&](unsigned keys,double pitch=0,double kick=0,bool hit=false,bool ground=true){
        b.begin(10,keys,0,0,0,ground,true);
        b.humanHit=hit;
        b.finish(t,pitch,0,true,kick,0,true);
        t+=10;
    };
    auto &e=b.d39;
    char buf[512];
    auto has=[&](const char *q,bool traces=true){
        e.report(buf,sizeof buf,1,t,traces);
        return std::strstr(buf,q)!=nullptr;
    };
    push(0);
    for(int i=0;i<12;i++){push(1,20,0,true);push(0);}
    push(0);
    assert(has("snap=REVIEW:12/12") && has("brief=REVIEW:12/12"));
    assert(has("snap=UNAVAILABLE",false));
    for(int i=0;i<4;i++){
        for(int j=0;j<5;j++)push(1,-j,1);
        push(0,-5);push(0);
    }
    assert(has("comp=REVIEW:4/4"));
    for(int i=0;i<10;i++){
        for(int j=0;j<18;j++)push(0,0,0,false,false);
        push(2);push(0);
    }
    assert(has("jump=REVIEW:10/10"));
    for(int i=0;i<14;i++)for(int j=0;j<14;j++)push(j<5?4:0);
    assert(has("duck=REVIEW:12/12"));
    b.interrupt();
    assert(!e.snap.n && !e.jump.n && !e.duck.n && !e.compensation.n);
    push(0);
    for(int i=0;i<20;i++){push(1,20,0,true);t-=10;push(1);push(0);}
    assert(!e.snap.n && !e.brief.n);
    for(int i=0;i<20;i++){push(1,20);push(0);}
    assert(!e.snap.n);
    push(1,20,0,true);t+=90;push(0);push(0);
    assert(!e.snap.n);
    push(1,20,0,true);push(0);push(0);
    assert(e.snap.n==1);
    assert(!e.snap.read(t+60000,1,100).n);
    t=1;push(0);assert(!e.snap.n);
    push(0,std::numeric_limits<double>::quiet_NaN());
    assert(e.pending.t<0);
    for(int trial=0;trial<1000;trial++){
        b={};push(0);
        for(int i=0;i<16;i++){
            for(int j=0;j<7;j++)push(1,(i+j+trial)%10,.6,j==0);
            push(0);push(0);
        }
        assert(!has("REVIEW") && has("comp=OBSERVED:0/16"));
    }
    std::printf("D39 five signals and 1000 neutral controls OK bytes=%zu\n",sizeof(e));
}
