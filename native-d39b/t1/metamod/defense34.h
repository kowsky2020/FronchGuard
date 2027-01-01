#pragma once
extern "C" int fg_auth_review_snapshot(const char *,unsigned int,unsigned char *,unsigned int);

// Pre-hook only. Leave visibility for admitted humans to the existing stack.
// Never force inclusion or alter an entity state or a PVS buffer.
static int FG_Pack32(entity_state_s *,int,edict_t *ent,edict_t *host,int,int player,unsigned char *) {
    if(!player || !host || !ent || host==ent || host->free || ent->free || FG_LiveExempt(host))
        RETURN_META_VALUE(MRES_IGNORED,0);
    const int slot=FG_Slot(host);
    if(!slot || slot>fg_max_clients || !fg_health_map_active)
        RETURN_META_VALUE(MRES_IGNORED,0);
    auto &s=fg_sessions[slot];
    if(!FG_InputAllowed(host)){
        if(s.active)++s.hidden32;
        RETURN_META_VALUE(MRES_SUPERCEDE,0);
    }
    ++s.deferred32;
    RETURN_META_VALUE(MRES_IGNORED,0);
}

static void FG_Status34(int slot) {
    const auto &s=fg_sessions[slot];
    unsigned char data[16]={};
    const int rc=FG_Mapped(slot)?fg_auth_review_snapshot(fg_queries[slot].id,32,data,sizeof(data)):-1;
    const char *runtime[]={"STARTING","CURRENT","MEMORY","MODULE","STALE","PARTIAL"};
    const char *inventory[]={"WAITING","PROFILE_CONFLICT","INVALID","SCANNING","INCOMPLETE",
        "UNKNOWN_BASELINE","DIFFERENCE","ADDITIONAL","OBSERVED_MATCH"};
    const bool fresh=!rc && data[0]==2;
    const char *missing=rc?"UNAVAILABLE":data[0]==1?"EXPIRED":"UNBOUND";
    auto count=[&](unsigned i){
        unsigned v=0;
        if(fresh)for(unsigned j=i;j<i+4;j++)v=(v<<8)|data[j];
        return v;
    };
    char msg[384];
    std::snprintf(msg,sizeof(msg),
        "  slot=%d D32_hidden=%llu delegated=%llu D33_runtime=%s current=%u partial=%u drops=%u D34_resources=%s overlay=UNOBSERVED\n",
        slot,(unsigned long long)s.hidden32,(unsigned long long)s.deferred32,
        fresh?(data[1]<6?runtime[data[1]]:"WAITING"):missing,count(4),count(8),count(12),
        fresh?(data[2]<9?inventory[data[2]]:"INVALID"):missing);
    g_engfuncs.pfnServerPrint(msg);
}
