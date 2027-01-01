#include "fg_snap27.h"
#include "fg_behavior31.h"
#pragma once
#include <cmath>
#include <cstdint>

// Aggregate completed attack-button episodes, not weapon shots or reaction times.
// A release must be observed before a new onset is eligible. Reset censors partial episodes.
struct FG_AttackEpisodes {
    std::uint64_t completed=0, with_trace=0, without_trace=0, first_command_trace=0,
        later_command_trace=0, held_commands=0, interrupted=0, left_censored=0;
    bool known_release=false, active=false, unknown_hold=false;
    std::uint64_t pending_commands=0;
    bool pending_trace=false, pending_first=false;
    void reset() noexcept {
        if(active) ++interrupted;
        known_release=active=unknown_hold=false;
        pending_commands=0;pending_trace=pending_first=false;
    }
    void observe(bool pressed,bool trace) noexcept {
        if(!pressed) {
            if(active) {
                ++completed;held_commands+=pending_commands;
                if(pending_trace) {
                    ++with_trace;
                    if(pending_first) ++first_command_trace;else ++later_command_trace;
                } else ++without_trace;
            }
            known_release=true;active=unknown_hold=false;
            pending_commands=0;pending_trace=pending_first=false;
            return;
        }
        if(!active) {
            if(!known_release) {
                if(!unknown_hold) {++left_censored;unknown_hold=true;}
                return;
            }
            active=true;known_release=false;
        }
        ++pending_commands;
        if(trace) {pending_trace=true;if(pending_commands==1)pending_first=true;}
    }
};

// Server recoil-state aggregates only. Attack commands are not weapon shots.
// Do not infer client rendering, recoil compensation, spread or cheating.
struct FG_RecoilContext {
    std::uint64_t samples=0, with_trace=0, nonzero=0, invalid=0, interrupted=0;
    double before_sum=0, after_sum=0, before=0;
    bool pending=false;
    void reset() noexcept {
        if(pending) ++interrupted;
        pending=false;
    }
    static bool magnitude(double x,double y,double z,double &m) noexcept {
        if(!std::isfinite(x)||!std::isfinite(y)||!std::isfinite(z))return false;
        m=std::hypot(std::hypot(x,y),z);
        return std::isfinite(m);
    }
    void begin(bool eligible,double x,double y,double z) noexcept {
        reset();
        if(!eligible)return;
        if(!magnitude(x,y,z,before)){++invalid;return;}
        pending=true;
    }
    void end(bool eligible,bool trace,double x,double y,double z) noexcept {
        if(!pending)return;
        if(!eligible){reset();return;}
        pending=false;
        double after=0;
        if(!magnitude(x,y,z,after)){++invalid;return;}
        ++samples;
        if(trace)++with_trace;
        if(before>0||after>0)++nonzero;
        before_sum+=before;after_sum+=after;
    }
    double mean_before()const noexcept{return samples?before_sum/samples:0;}
    double mean_after()const noexcept{return samples?after_sum/samples:0;}
};

// Completed jump-button episodes and coarse server movement context only.
// No jump-success, automation, timing threshold or cheat verdict is inferred.
struct FG_JumpContext {
    std::uint64_t completed=0, ground_onset=0, contextual_onset=0,
        held_commands=0, interrupted=0, left_censored=0;
    bool known_release=false, active=false, unknown_hold=false, started_ground=false;
    bool pending=false, pending_pressed=false, pending_ground=false;
    std::uint64_t held=0;
    void reset() noexcept {
        if(active) ++interrupted;
        known_release=active=unknown_hold=started_ground=pending=false;
        held=0;
    }
    void begin(bool eligible,bool pressed,bool ground) noexcept {
        if(pending || !eligible) reset();
        if(!eligible)return;
        pending=true;pending_pressed=pressed;pending_ground=ground;
    }
    void end(bool eligible) noexcept {
        if(!eligible){reset();return;}
        if(!pending)return;
        pending=false;
        if(!pending_pressed){
            if(active){
                ++completed;held_commands+=held;
                if(started_ground)++ground_onset;else ++contextual_onset;
            }
            known_release=true;active=unknown_hold=started_ground=false;held=0;
            return;
        }
        if(!active){
            if(!known_release){if(!unknown_hold){++left_censored;unknown_hold=true;}return;}
            active=true;known_release=false;started_ground=pending_ground;
        }
        ++held;
    }
};

// Observation of server trace callbacks and completed commands. No cheat verdict.
struct FG_AimEvidence {
    std::uint64_t commands=0, angle_pairs=0, trace_events=0, trace_in_command=0,
        trace_outside_command=0, trace_commands=0, trace_commands_with_angle=0,
        trace_commands_attack=0, trace_commands_no_attack=0, discarded_commands=0;
    FG_AttackEpisodes episodes;
    FG_RecoilContext recoil;
    FG_JumpContext jump;
    double angle_sum=0, trace_angle_sum=0;
    FG_Snap27 snap; FG_Behavior31 behavior;
    bool open=false, previous_valid=false, pair=false, attack=false, hit=false;
    double prev_pitch=0,prev_yaw=0,pitch=0,yaw=0,delta=0;
    void reset_interval() noexcept {
        snap.interrupt();behavior.interrupt();
        episodes.reset();
        recoil.reset();
        jump.reset();
        if(open) ++discarded_commands;
        open=previous_valid=pair=attack=hit=false;
    }
    void begin(double p,double y,bool pressed,bool alive) noexcept {
        if(open) reset_interval();
        if(!alive||!std::isfinite(p)||!std::isfinite(y)){reset_interval();return;}
        pitch=std::remainder(p,360.0);yaw=std::remainder(y,360.0);
        pair=previous_valid;
        delta=pair?std::hypot(std::remainder(pitch-prev_pitch,360.0),std::remainder(yaw-prev_yaw,360.0)):0;
        attack=pressed;hit=false;open=true;
    }
    void trace() noexcept {
        ++trace_events;
        if(open){++trace_in_command;hit=true;}
        else ++trace_outside_command;
    }
    void end() noexcept {
        if(!open)return;
        ++commands;
        if(pair){++angle_pairs;angle_sum+=delta;}
        if(hit){
            ++trace_commands;
            if(attack)++trace_commands_attack;else ++trace_commands_no_attack;
            if(pair){++trace_commands_with_angle;trace_angle_sum+=delta;}
        }
        episodes.observe(attack,hit);
        prev_pitch=pitch;prev_yaw=yaw;previous_valid=true;open=false;
    }
    double mean_angle() const noexcept {return angle_pairs?angle_sum/angle_pairs:0;}
    double mean_trace_angle() const noexcept {return trace_commands_with_angle?trace_angle_sum/trace_commands_with_angle:0;}
};
