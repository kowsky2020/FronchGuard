#pragma once
// This post hook observes a return value, not delivery to the client.
static int FG_Post35(entity_state_s *,int,edict_t *ent,edict_t *host,int,int player,unsigned char *){
    if(!player || !host || !ent || host==ent || host->free || ent->free ||
       !fg_health_map_active || FG_LiveExempt(host)) RETURN_META_VALUE(MRES_IGNORED,0);
    const int slot=FG_Slot(host);
    if(!slot || slot>fg_max_clients || !fg_sessions[slot].active)
        RETURN_META_VALUE(MRES_IGNORED,0);
    auto &v=fg_sessions[slot].visibility35;
    const bool replaced=gpMetaGlobals->status>=MRES_OVERRIDE;
    if(replaced)++v.overrides;
    const auto *value=static_cast<const int *>(replaced?gpMetaGlobals->override_ret:gpMetaGlobals->orig_ret);
    if(!value)++v.unknown;
    else if(*value==0)++v.omitted;
    else if(*value==1)++v.included;
    else ++v.unknown;
    RETURN_META_VALUE(MRES_IGNORED,0);
}
static void FG_Status35(int slot){
    const auto &v=fg_sessions[slot].visibility35;
    const auto &f=fg_complete35;
    char line[384];
    std::snprintf(line,sizeof(line),
        "  slot=%d D35_omit=%llu include=%llu unknown=%llu overrides=%llu frames=%u span_us=%lld peak_us=%lld gt10ms=%u gt20ms=%u end_us=%lld\n",
        slot,v.omitted,v.included,v.unknown,v.overrides,f.n,f.last-f.start,f.peak,f.over10,f.over20,f.last);
    g_engfuncs.pfnServerPrint(line);
}
