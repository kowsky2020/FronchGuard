#include "fg_behavior31.h"
#include <chrono>
#include <cstdio>
int main(int argc,char **argv){
    if(argc!=2)return 1;
    FG_Behavior31 b[2]{};
    auto start=std::chrono::steady_clock::now();
    for(int j=0;j<500000;j++)for(int i=0;i<2;i++){
        const int phase=(j+i*5)%100;
        auto &v=b[i];
        v.begin(8,phase>20 && phase<40,phase<50?150:-150,0,0,phase<60,true);
        v.finish(1+8*j,phase%7,phase%15,false,phase%3==1?1:0,0,true);
        asm volatile("" : : "g"(&v) : "memory");
    }
    auto us=std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now()-start).count();
    std::printf("REPLAY %s 1M %lld us %zu B per slot %llu landings\n",argv[1],(long long)us,sizeof(b[0]),(unsigned long long)b[0].landings);
}
