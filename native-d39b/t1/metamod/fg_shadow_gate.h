#pragma once
#include <cstring>
// LAB: no engine calls, no access enforcement, no proof/native endpoint input.
struct FG_ShadowGate {
    bool ever_bound = false;
    const char *terminal = nullptr;
    long long last_bound = -1;
    long long unavailable_since = -1;
    const char *state = "PENDING";
    const char *step(bool exempt, long long now, long long joined,
                     const char *auth, long long observed) {
        if (exempt) return state="EXEMPT";
        if (terminal) return state=terminal;
        if (now<0 || joined<0 || now<joined) return state="CLOCK_UNAVAILABLE";
        const bool fresh = observed>=joined && observed<=now && now-observed<3;
        if (fresh && std::strcmp(auth,"BOUND")==0) {
            ever_bound=true;
            last_bound=observed;
            unavailable_since=-1;
            return state="WOULD_ALLOW_SESSION";
        }
        if (ever_bound) {
            if (fresh && (std::strcmp(auth,"NOT_BOUND")==0 || std::strcmp(auth,"EXPIRED")==0))
                return state=terminal="WOULD_KICK_INVALID_SESSION";
            // On a stale observation (including a frame stall), allow a bounded
            // fresh-query recovery period before the existing fail-closed kick.
            if (unavailable_since<0) unavailable_since=now;
            if (last_bound>=0 && now-last_bound>=4 && now-unavailable_since>=3)
                return state=terminal="WOULD_KICK_AUTH_UNAVAILABLE";
            return state="WAITING_AUTH_REFRESH";
        }
        if (now-joined>=45) return state=terminal="WOULD_KICK_AUTH_REQUIRED";
        return state="PENDING";
    }
};
