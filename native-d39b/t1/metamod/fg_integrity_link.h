// Historical connection snapshot; read-only, not an access input.
#pragma once
#include "fg_player_link.h"
static const char *FG_IntegrityStatus(int slot,long long now){
    if(!FG_Mapped(slot))return "NO_MAPPING";
    return FG_QueryFresh(slot,now)?fg_queries[slot].integrity_state:"AUTH_UNREACHABLE_OR_WAITING";
}
