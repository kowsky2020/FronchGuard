#pragma once
#include "fg_command_audit.h"
#include "fg_timing_audit.h"

// Server-observed review triage, not proof of cheating. Only invoked on demand.
// Does not affect gate, command mutation, authorization or sanctions.
struct FG_DetectionReview {
    bool input_review=false;
    bool timing_review=false;
    bool timing_available=false;
    const char *state="INSUFFICIENT";
};
inline FG_DetectionReview FG_EvaluateDetectionReview(const FG_CommandAudit &a,
                                                     const FG_TimingAudit &t) noexcept {
    FG_DetectionReview r;
    r.input_review=a.nonfinite_angles!=0 || a.nonfinite_move!=0;
    r.timing_review=t.repeated_deviation;
    r.timing_available=t.blocks!=0;
    if(r.input_review && r.timing_review)r.state="REVIEW_MULTIPLE";
    else if(r.input_review)r.state="REVIEW_INPUT";
    else if(r.timing_review)r.state="REVIEW_TIMING";
    else if(!a.commands || !r.timing_available)r.state="INSUFFICIENT";
    else r.state="NO_REVIEW_SIGNAL";
    return r;
}
