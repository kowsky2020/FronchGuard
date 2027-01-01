#pragma once
#include <cmath>
#include <cstdint>
#include "fg_command_validation.h"

// Server-side position context only. Not a speed limit or cheat verdict.
// Samples use the existing command frame clock, not packet arrival time.
struct FG_MovementContext {
    struct Block {
        std::uint64_t id=0, elapsed=0, ground_ms=0, contextual_ms=0, unknown_ms=0, samples=0, max_gap=0;
        double ground_path=0, contextual_path=0, timing_ratio=0;
        bool complete=false;
    } last;
    long long start=-1, prev=-1;
    double px=0,py=0;
    bool prev_valid=false, prev_ground=false;
    std::uint64_t seen_blocks=0, seen_breaks=0, seen_unusable=0;
    Block current;
    void reset_interval() noexcept {
        start=prev=-1; prev_valid=prev_ground=false; current=Block{};
    }
    void sample(long long ms,double x,double y,bool valid,bool ground) noexcept {
        if(ms<0) return;
        valid=valid&&std::isfinite(x)&&std::isfinite(y);
        if(prev==ms) return; // one position sample per distinct frame timestamp
        if(prev>=0 && ms<prev){reset_interval();}
        if(prev<0){start=ms;}
        else {
            const auto dt=static_cast<std::uint64_t>(ms-prev);
            if(dt>current.max_gap)current.max_gap=dt;
            if(valid&&prev_valid){
                const double d=std::hypot(x-px,y-py);
                if(!std::isfinite(d))current.unknown_ms+=dt;
                else if(ground&&prev_ground){current.ground_ms+=dt;current.ground_path+=d;}
                else{current.contextual_ms+=dt;current.contextual_path+=d;}
            }else current.unknown_ms+=dt;
        }
        ++current.samples; prev=ms;px=x;py=y;prev_valid=valid;prev_ground=ground;
    }
    void observe(long long ms,double x,double y,bool valid,bool ground,const FG_CommandValidation &v) noexcept {
        const auto &t=v.timing;
        if(v.breaks!=seen_breaks||t.unusable!=seen_unusable){reset_interval();}
        seen_breaks=v.breaks;seen_unusable=t.unusable;
        if(ms<0||v.window_start<0){reset_interval();seen_blocks=t.blocks;return;}
        if(t.blocks!=seen_blocks){
            sample(ms,x,y,valid,ground);
            last=current;last.id=t.blocks;last.elapsed=t.last_elapsed;last.timing_ratio=t.last_ratio;
            last.complete=t.blocks==seen_blocks+1 && start>=0 && prev>=start &&
                static_cast<std::uint64_t>(prev-start)==last.elapsed && last.unknown_ms==0 &&
                last.ground_ms+last.contextual_ms==last.elapsed && last.samples>=2;
            seen_blocks=t.blocks;reset_interval();
        }
        // Start only at the first observed command of a new timing block.
        if(start<0 && (t.pending!=0 || v.window_start!=ms))return;
        sample(ms,x,y,valid,ground);
    }
};
