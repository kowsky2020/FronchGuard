#include "fg_behavior31.h"
#include <cassert>
#include <cstring>
#include <cstdio>
#include <random>
#ifdef NDEBUG
#error Assertions required
#endif
int main(){
    std::mt19937 rng(36);
    unsigned review=0, checks=0, missing=0;
    for(int i=0;i<500;i++){
        FG_Pattern36 p;
        long long t=1;
        for(int j=0;j<45;j++){
            const int count=1+rng()%15;
            const int flight=20+rng()%20;
            const int hop=rng()%8;
            const bool hit=(rng()%4==0);
            for(int k=0;k<60;k++){
                const unsigned buttons=(k<count?1u:0u)|(k==flight+hop?2u:0u);
                double x=double(int(rng()%61)-30)*.1;
                double y=std::remainder(j*7.+k*.8,360.);
                p.observe({t,x,y,k<count?1.:0.,0.,buttons,k>=flight,k==0 && hit});
                t+=6+rng()%9;
            }
        }
        char line[512];p.report(line,sizeof line,1,t,true);
        review+=std::strstr(line,"REVIEW")!=nullptr;
        missing+=std::strstr(line,"INSUFFICIENT")!=nullptr || std::strstr(line,"UNAVAILABLE")!=nullptr;
        ++checks;
    }
    std::printf("D36 neutral sessions=%u review=%u incomplete=%u\n",checks,review,missing);
    assert(!review);
    FG_Pattern36 p;
    for(int j=0;j<20;j++){
        for(int k=0;k<35;k++)
            p.observe({1+(j*35+k)*10,0.,0.,0.,0.,k==25?2u:0u,k>=25,false});
    }
    assert(p.hop.read(7001,10,90).yes>=10);
    puts("D36 ambiguity: repeated manual first-ground jumps also flag review");
}
