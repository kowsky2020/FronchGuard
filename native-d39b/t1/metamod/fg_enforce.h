#pragma once
#include <cstring>
// No engine side effects. Only terminal shadow decisions can request a kick.
static inline const char *FG_KickReason(const char *decision) {
    if (!decision) return nullptr;
    if (std::strcmp(decision,"WOULD_KICK_AUTH_REQUIRED")==0) return "authorization required";
    if (std::strcmp(decision,"WOULD_KICK_INVALID_SESSION")==0) return "session invalid or expired";
    if (std::strcmp(decision,"WOULD_KICK_AUTH_UNAVAILABLE")==0) return "Auth unavailable";
    return nullptr;
}
static inline bool FG_CanKick(bool enabled, bool eligible, bool active, bool exempt,
                              bool queued, int expected_uid, int live_uid, bool live_exempt) {
    return enabled && eligible && active && !exempt && !queued && expected_uid>0 &&
           expected_uid==live_uid && !live_exempt;
}
