#pragma once
#include <cmath>
#include <cstdint>

// Observation only. These are usercmd counters, not shots, speed or cheat verdicts.
// No allocation, I/O, timers or network operations in this path.
struct FG_CommandAudit {
    std::uint64_t commands=0, attack_held=0, jump_held=0;
    std::uint64_t zero_msec=0, nonfinite_angles=0, nonfinite_move=0;
    void observe(float pitch,float yaw,float roll,float forward,float side,float up,
                 unsigned msec,unsigned buttons) noexcept {
        ++commands;
        if(buttons & 1u) ++attack_held; // IN_ATTACK
        if(buttons & 2u) ++jump_held;   // IN_JUMP
        if(msec==0) ++zero_msec;
        if(!std::isfinite(pitch)||!std::isfinite(yaw)||!std::isfinite(roll)) ++nonfinite_angles;
        if(!std::isfinite(forward)||!std::isfinite(side)||!std::isfinite(up)) ++nonfinite_move;
    }
};
