#pragma once
struct FG_Visibility35 {
    unsigned long long omitted=0,included=0,unknown=0,overrides=0;
};
struct FG_Frame35 {
    long long start=-1,last=-1,peak=0,peakAt=-1;
    unsigned n=0,over10=0,over20=0;
};
static FG_Frame35 fg_window35,fg_complete35;
static void FG_FrameSample35(long long us){
    auto &w=fg_window35;
    if(us<0 || w.last<0 || us<w.last){
        w={}; fg_complete35={};
        if(us>=0)w.start=w.last=us;
        return;
    }
    const auto gap=us-w.last;
    ++w.n; w.last=us;
    w.over10+=gap>10000;
    w.over20+=gap>20000;
    if(gap>w.peak){w.peak=gap;w.peakAt=us;}
    if(us-w.start>=10000000){
        fg_complete35=w;
        w={}; w.start=w.last=us;
    }
}
