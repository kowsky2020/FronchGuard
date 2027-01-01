// Regression replay for D31.1. Counts are observations, not sanctions.
#include <cassert>
#include <cstring>
#include "fg_behavior31.h"
#include "fg_snap27.h"
#include <cstdio>
int main(){
 for(int n=1;n<=5;++n){
  FG_Behavior31 b; FG_Snap27 s;
  for(int i=0;i<3000;i++){
    int t=1000+8*n*(i/n);
    bool attack=(i%60>=4 && i%60<=9);
    s.observe(t,0,0,attack,false);
    b.begin(8,attack,0,0,0,i%60<30,true);
    b.finish(t,0,0,false,attack?1:0,0,true);
  }
  auto tap=b.taps.read(25000,1,100),kick=b.recoil.read(25000,1,100),land=b.landing.read(25000,1,100);
  assert(s.edges==50 && tap.n==16 && kick.n==16 && land.n==16);
  assert(!s.returns && !tap.yes && !kick.yes && !land.yes);
  assert(!std::strcmp(b.timing(25000),"OBSERVED"));
  printf("batch=%d D27=%llu D28=%u D29=%u land=%u timing=%s\n",n,(unsigned long long)s.edges,tap.n,kick.n,land.n,b.timing(25000));
 }
}
