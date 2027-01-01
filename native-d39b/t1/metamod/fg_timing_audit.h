#pragma once
#include <cstdint>

// Descriptive timing audit only; not a detector or an authorization decision.
// A block comprises five consecutive usable LAB02 windows. No per-command
// allocations or I/O. Ratios compare client-declared msec with frame clock.
struct FG_TimingAudit {
    std::uint64_t usable=0, unusable=0, blocks=0, within=0, above=0, below=0;
    std::uint64_t discarded_partial_blocks=0, pending=0;
    std::uint64_t pending_declared=0, pending_elapsed=0;
    std::uint64_t last_declared=0, last_elapsed=0;
    double last_ratio=0, min_ratio=0, max_ratio=0;
    // LAB09-A: retain a review candidate for this connection, never a verdict.
    int review_direction=0;
    bool repeated_deviation=false;
    void review_block(int direction) noexcept {
        if(direction!=0 && direction==review_direction) repeated_deviation=true;
        review_direction=direction;
    }
    void discontinuity() noexcept {
        if(pending) ++discarded_partial_blocks;
        pending=pending_declared=pending_elapsed=0;
        review_direction=0;
    }
    void window(std::uint64_t commands,std::uint64_t declared,
                std::uint64_t elapsed,bool zero_duration) noexcept {
        if(!commands||!declared||!elapsed||zero_duration){++unusable;discontinuity();return;}
        ++usable;++pending;pending_declared+=declared;pending_elapsed+=elapsed;
        if(pending!=5)return;
        last_declared=pending_declared;last_elapsed=pending_elapsed;
        last_ratio=100.0*static_cast<double>(last_declared)/static_cast<double>(last_elapsed);
        if(!blocks||last_ratio<min_ratio)min_ratio=last_ratio;
        if(!blocks||last_ratio>max_ratio)max_ratio=last_ratio;
        ++blocks;
        // Exploratory +/-10% band, not a calibrated cheat threshold.
        if(last_ratio>110.0){++above;review_block(1);}
        else if(last_ratio<90.0){++below;review_block(-1);}
        else {++within;review_block(0);}
        pending=pending_declared=pending_elapsed=0;
    }
};
