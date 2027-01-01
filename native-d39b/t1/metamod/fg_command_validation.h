#pragma once
#include <cmath>
#include <cstdint>
#include "fg_timing_audit.h"

// Diagnostic only. Frame timestamps are not packet arrival timestamps.
// All fields are per connection; no I/O, allocation or enforcement.
struct FG_CommandValidation {
    std::uint64_t declared_ms=0, attack_edges=0, jump_edges=0;
    std::uint64_t same_frame_pairs=0, frame_gap_max_ms=0, breaks=0;
    std::uint64_t yaw_pairs=0, windows=0, last_window_commands=0;
    std::uint64_t last_window_declared_ms=0, last_window_elapsed_ms=0;
    double max_yaw_delta=0;
    long long prev_ms=-1, window_start=-1;
    std::uint64_t window_commands=0, window_declared_ms=0;
    unsigned prev_buttons=0;
    double prev_yaw=0;
    bool prev_yaw_valid=false, window_zero_duration=false;
    FG_TimingAudit timing;

    void discontinuity() noexcept {
        if(prev_ms>=0) ++breaks;
        prev_ms=window_start=-1;
        prev_yaw_valid=false;
        window_commands=window_declared_ms=0;
        window_zero_duration=false;
        timing.discontinuity();
    }
    void observe(long long frame_ms,unsigned msec,unsigned buttons,float pitch,float yaw,float roll) noexcept {
        declared_ms+=msec;
        if(frame_ms<0){discontinuity();return;}
        if(prev_ms>=0 && (frame_ms<prev_ms || frame_ms-prev_ms>1000)) discontinuity();
        const bool valid=std::isfinite(pitch)&&std::isfinite(yaw)&&std::isfinite(roll);
        if(prev_ms>=0){
            const auto gap=static_cast<std::uint64_t>(frame_ms-prev_ms);
            if(!gap) ++same_frame_pairs;
            if(gap>frame_gap_max_ms) frame_gap_max_ms=gap;
            if((buttons&1u)&&!(prev_buttons&1u)) ++attack_edges;
            if((buttons&2u)&&!(prev_buttons&2u)) ++jump_edges;
            if(valid&&prev_yaw_valid){
                const double delta=std::abs(std::remainder(static_cast<double>(yaw)-prev_yaw,360.0));
                if(delta>max_yaw_delta) max_yaw_delta=delta;
                ++yaw_pairs;
            }
        }
        if(window_start<0) window_start=frame_ms;
        if(frame_ms-window_start>=1000){
            ++windows;
            last_window_commands=window_commands;
            last_window_declared_ms=window_declared_ms;
            last_window_elapsed_ms=static_cast<std::uint64_t>(frame_ms-window_start);
            timing.window(window_commands,window_declared_ms,last_window_elapsed_ms,window_zero_duration);
            window_zero_duration=false;
            window_start=frame_ms;
            window_commands=window_declared_ms=0;
        }
        ++window_commands;window_declared_ms+=msec;
        if(!msec)window_zero_duration=true;
        prev_ms=frame_ms;prev_buttons=buttons;
        prev_yaw_valid=valid;
        if(valid) prev_yaw=yaw;
    }
};
