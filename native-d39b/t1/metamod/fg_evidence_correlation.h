#pragma once
#include <cstring>
#include "fg_detection_review.h"

// Read-only triage of existing reports; no enforcement input, scoring or cheat verdict.
struct FG_Correlation {
    const char *state;
    bool client_difference;
    bool client_reports_complete;
    bool server_review;
    bool server_review_available;
};
inline bool FG_StatusEquals(const char *value,const char *expected) noexcept {
    return value && std::strcmp(value,expected)==0;
}
inline FG_Correlation FG_CorrelateEvidence(const char *integrity,const char *loaded,
                                          const char *resources,const FG_DetectionReview &review) noexcept {
    const bool diff=FG_StatusEquals(integrity,"REPORTED_DIFFERENT") ||
        FG_StatusEquals(loaded,"REPORTED_DIFFERENT") ||
        FG_StatusEquals(resources,"OBSERVED_DIFFERENT");
    const bool available=(FG_StatusEquals(integrity,"REPORTED_MATCH") || FG_StatusEquals(integrity,"REPORTED_DIFFERENT")) &&
        (FG_StatusEquals(loaded,"REPORTED_MATCH") || FG_StatusEquals(loaded,"REPORTED_DIFFERENT")) &&
        (FG_StatusEquals(resources,"OBSERVED") || FG_StatusEquals(resources,"OBSERVED_DIFFERENT"));
    const bool server=review.input_review || review.timing_review;
    const bool server_available=FG_StatusEquals(review.state,"NO_REVIEW_SIGNAL");
    // The disk and loaded-image reports may overlap; do not count them as independent votes.
    const char *state=diff&&server?"BOTH_SOURCES_REVIEW":diff?"CLIENT_REPORT_REVIEW":
        server?"SERVER_REVIEW":!available||!server_available?"INCOMPLETE":"NO_SIGNAL_IN_AVAILABLE_REPORTS";
    return {state,diff,available,server,server_available||server};
}
