#ifdef NDEBUG
#error assertions required
#endif
#include "fixture27.h"
#include <chrono>
#include <random>
int main(){
    FG_Pattern36 p;
    FG_Review37 r;
    const auto fill=[&](int mask,long long t){
        for(int i=0;i<16;i++){
            if(mask&1)p.aim.add(t-15+i,true);
            if(mask&2)p.tap.add(t-15+i,true);
            if(mask&4)p.recoil.add(t-15+i,true);
            if(mask&8)p.hop.add(t-15+i,true);
        }
        p.pending.t=t;if(mask&3)p.lastHit=t;
    };
    for(int mask=0;mask<16;mask++){
        p={};r={};fill(mask,10000);
        const unsigned n=!!(mask&3)+!!(mask&4)+!!(mask&8);
        assert(r.evaluate(p,10000,true)==(n>=2));
        assert(r.result.families==n && r.result.mask==unsigned(mask));
        assert(!r.evaluate(p,10000,true));
        assert(!r.evaluate(p,11000,true) && !r.result.eligible);
        assert(!r.evaluate(p,12000,true));
    }
    p={};r={};fill(3,10000);
    assert(!r.evaluate(p,10000,true) && r.result.families==1);
    fill(4,11000);
    assert(!r.evaluate(p,11000,false) && r.result.families==1);
    p.pending.t=12000;
    assert(r.evaluate(p,12000,true) && r.events==1);
    char msg[340];r.format(msg,sizeof msg,1,3);
    assert(std::strstr(msg,"state=REVIEW mask=7") && std::strstr(msg,"observation_only"));
    for(int i=13000;i<72000;i+=1000){
        fill(15,i);assert(!r.evaluate(p,i,true));
    }
    fill(12,72000);assert(r.evaluate(p,72000,true) && r.events==2);
    r.invalidate(73000);p.pending.t=74000;
    assert(!r.evaluate(p,74000,true) && !r.result.mask);
    p={};r={};fill(4,1000);fill(8,17000);
    assert(!r.evaluate(p,17000,true) && r.result.mask==8);
    assert(!r.evaluate(p,100,true) && !r.result.mask);
    FG_FrameSample35(-1);FG_FrameSample35(0);FG_FrameSample35(6000000);FG_FrameSample35(10000000);
    assert(fg_complete35.peakAt==6000000);
    std::mt19937 rng(37);
    for(int i=0;i<1000;i++){
        FG_Review37 a;
        FG_Pattern36 x;
        for(int j=1;j<=60;j++){
            const int t=j*1000;x.pending.t=t;x.lastHit=t;
            const bool edge=rng()%4==0;
            x.aim.add(t,edge && rng()%4==0);
            x.tap.add(t,edge);
            x.hop.add(t,i%2 || rng()%5==0);
            x.recoil.add(t,rng()%20==0);
            assert(!a.evaluate(x,t,true));
        }
    }
    p={};fill(15,10000);
    auto start=std::chrono::steady_clock::now();
    int hits=0;
    for(int j=0;j<100000;j++){
        FG_Review37 q;hits+=q.evaluate(p,10000,true);
        asm volatile("" : : "g"(&q) : "memory");
    }
    assert(hits==100000);
    auto us=std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now()-start).count();
    std::printf("D37 masks=16 neutral=1000 reviews=0 100k evaluations %lld us bytes=%zu OK\n",(long long)us,sizeof(r));
}
