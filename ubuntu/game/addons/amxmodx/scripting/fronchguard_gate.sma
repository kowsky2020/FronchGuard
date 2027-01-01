#include <amxmodx>
#include <sockets>
#include <fakemeta>

#define FG_PORT 27022
#define FG_MAX 32
#define FG_GRACE 45.0
#define FG_CHECK_TIMEOUT 4.0
#define FG_RESPONSE_TIMEOUT 1.0
#define FG_PAIR_REPEAT 3.0
#define FG_NATIVE_FALLBACK 8.0

new bool:g_present[FG_MAX + 1];
new bool:g_authorized[FG_MAX + 1];
new bool:g_kicking[FG_MAX + 1];
new bool:g_kick_sent[FG_MAX + 1];
new Float:g_kick_at[FG_MAX + 1];
new g_kick_reason[FG_MAX + 1][64];
new g_sock[FG_MAX + 1];
new g_id[FG_MAX + 1][33], g_nonce[FG_MAX + 1][33], g_code[FG_MAX + 1][33];
new g_ip[FG_MAX + 1][32];
new g_port[FG_MAX + 1];
new Float:g_joined[FG_MAX + 1], Float:g_sent[FG_MAX + 1], Float:g_next[FG_MAX + 1], Float:g_last_ok[FG_MAX + 1];
new Float:g_next_pair[FG_MAX + 1];

public plugin_init() {
    register_plugin("FronchGuard Gate LAB", "0.2.4b-fallback", "FronchGuard");
    register_clcmd("fg_pair", "cmd_pair");
    register_clcmd("jointeam", "cmd_team");
    register_clcmd("joinclass", "cmd_team");
    register_clcmd("menuselect", "cmd_team");
    register_forward(FM_CmdStart, "on_cmd_start");
    set_task(0.25, "gate_tick", 27022, "", 0, "b");
    log_amx("FG Gate LAB active; UDP 127.0.0.1:%d", FG_PORT);
}
stock close_socket(id) {
    if (g_sock[id] > 0) socket_close(g_sock[id]);
    g_sock[id] = 0;
}
stock reset_player(id) {
    close_socket(id);
    g_present[id] = false; g_authorized[id] = false; g_kicking[id] = false;
    g_kick_sent[id] = false; g_kick_at[id] = 0.0; g_kick_reason[id][0] = 0;
    g_id[id][0] = 0; g_nonce[id][0] = 0; g_code[id][0] = 0; g_ip[id][0] = 0; g_port[id] = 0;
    g_joined[id] = 0.0; g_sent[id] = 0.0; g_next[id] = 0.0; g_last_ok[id] = 0.0; g_next_pair[id] = 0.0;
}
// This is an identifier, not a cryptographic secret. Auth generates the actual random code.
stock make_id(output[], len) {
    formatex(output, len, "%d%d%d%d", random_num(10000000, 99999999), random_num(10000000, 99999999), random_num(10000000, 99999999), random_num(10000000, 99999999));
}
public client_putinserver(id) {
    reset_player(id);
    if (is_user_bot(id) || is_user_hltv(id)) return;
    g_present[id] = true;
    make_id(g_id[id], 32);
    get_user_ip(id, g_ip[id], 31, 1);
    new endpoint[48], host[32], port[8];
    get_user_ip(id, endpoint, charsmax(endpoint), 0);
    strtok(endpoint, host, charsmax(host), port, charsmax(port), ':');
    new p = str_to_num(port);
    if (equal(host, g_ip[id]) && p > 0 && p <= 65535) g_port[id] = p;
    g_joined[id] = get_gametime();
    g_next[id] = g_joined[id];
    client_print(id, print_console, "[FG] Waiting for FronchGuard automatic authorization.");
    log_amx("FG PENDING userid=%d", get_user_userid(id));
}
public plugin_cfg() {
    for (new id = 1; id <= get_maxplayers(); id++) {
        if (is_user_connected(id) && !g_present[id] && !is_user_bot(id) && !is_user_hltv(id)) client_putinserver(id);
    }
}
public client_disconnected(id, bool:drop, message[], maxlen) { reset_player(id); }
public plugin_end() { for (new id = 1; id <= FG_MAX; id++) close_socket(id); }
public cmd_team(id) {
    if (g_present[id] && !g_authorized[id]) {
        client_print(id, print_console, "[FG] Waiting for FronchGuard authorization.");
        return PLUGIN_HANDLED;
    }
    return PLUGIN_CONTINUE;
}
public on_cmd_start(id, uc, seed) {
    if (id < 1 || id > FG_MAX || !g_present[id] || g_authorized[id]) return FMRES_IGNORED;
    set_uc(uc, UC_Buttons, 0);
    set_uc(uc, UC_ForwardMove, 0.0);
    set_uc(uc, UC_SideMove, 0.0);
    set_uc(uc, UC_UpMove, 0.0);
    set_uc(uc, UC_Impulse, 0);
    return FMRES_HANDLED;
}
public cmd_pair(id) {
    if (!g_present[id]) return PLUGIN_HANDLED;
    if (g_authorized[id]) client_print(id, print_console, "[FG] Already authorized (session only).");
    else if (g_code[id][0]) client_print(id, print_console, "[FG] Pair code: %s", g_code[id]);
    else client_print(id, print_console, "[FG] Waiting for Auth challenge.");
    return PLUGIN_HANDLED;
}
// Native mode is opt-in and uses the same cvar as Metamod.
stock bool:native_kicks_enabled() {
    new ptr = get_cvar_pointer("fg_mm_enforce");
    if (!ptr) return false;
    return get_pcvar_float(ptr) == 1.0;
}
stock send_pending_kick(id) {
    if (g_kick_sent[id] || !is_user_connected(id)) return;
    new uid = get_user_userid(id);
    if (uid <= 0) return;
    g_kick_sent[id] = true;
    log_amx("FG KICK userid=%d reason=%s (AMXX owner/fallback)", uid, g_kick_reason[id]);
    server_cmd("kick #%d ^"FronchGuard: %s^"", uid, g_kick_reason[id]);
}
stock kick_player(id, const reason[]) {
    if (g_kicking[id]) return;
    g_authorized[id] = false;
    g_kicking[id] = true;
    close_socket(id);
    copy(g_kick_reason[id], charsmax(g_kick_reason[]), reason);
    g_kick_at[id] = get_gametime() + FG_NATIVE_FALLBACK;
    if (native_kicks_enabled()) {
        log_amx("FG FALLBACK_WAIT userid=%d reason=%s", get_user_userid(id), reason);
    } else {
        send_pending_kick(id);
    }
}
stock start_request(id, Float:now) {
    g_next[id] = now + 1.0;
    // Diagnostic metadata only. Normal NEW/CHECK logic stays unchanged.
    server_cmd("fg_mm_observe %d %d %s", id, get_user_userid(id), g_id[id]);
    new error;
    g_sock[id] = socket_open("127.0.0.1", FG_PORT, SOCKET_UDP, error, SOCK_NON_BLOCKING);
    if (g_sock[id] <= 0) { g_sock[id] = 0; return; }
    if (socket_is_writable(g_sock[id], 0) <= 0) { close_socket(id); return; }
    make_id(g_nonce[id], 32);
    new request[128];
    if (!g_code[id][0] && !g_authorized[id])
        formatex(request, charsmax(request), "NEW %s %s %s", g_id[id], g_ip[id], g_nonce[id]);
    else
        formatex(request, charsmax(request), "CHECK %s %s %s", g_id[id], g_ip[id], g_nonce[id]);
    if (g_port[id] > 0) {
        new suffix[12]; formatex(suffix, charsmax(suffix), " %d", g_port[id]);
        add(request, charsmax(request), suffix);
    }
    if (socket_send(g_sock[id], request, strlen(request)) <= 0) { close_socket(id); return; }
    g_sent[id] = now;
}
stock handle_reply(id, const reply[], Float:now) {
    new status[8], rid[33], nonce[33], code[33];
    new count = parse(reply, status, charsmax(status), rid, charsmax(rid), nonce, charsmax(nonce), code, charsmax(code));
    if (count < 3 || !equal(rid, g_id[id]) || !equal(nonce, g_nonce[id])) return;
    if (equal(status, "CODE") && count == 4 && !g_authorized[id] && !g_code[id][0] && strlen(code) == 32) {
        copy(g_code[id], 32, code);
        g_next_pair[id] = now;
        client_print(id, print_chat, "[FG] Waiting for FronchGuard automatic authorization.");
    } else if (equal(status, "OK") && count == 3 && (g_code[id][0] || g_authorized[id])) {
        g_last_ok[id] = now;
        if (!g_authorized[id]) {
            g_authorized[id] = true;
            g_code[id][0] = 0;
            log_amx("FG AUTHORIZED userid=%d (session only)", get_user_userid(id));
            client_print(id, print_chat, "[FG] Authorized. Press M to choose team.");
            client_print(id, print_console, "[FG] AUTHORIZED (session only, not game integrity).");
        }
    } else if (equal(status, "NO") && count == 3 && g_authorized[id]) {
        kick_player(id, "session invalid or expired");
    }
}
public gate_tick() {
    new Float:now = get_gametime();
    for (new id = 1; id <= get_maxplayers(); id++) {
        if (!g_present[id] || !is_user_connected(id)) continue;
        if (g_kicking[id]) {
            if (!native_kicks_enabled() || now >= g_kick_at[id]) send_pending_kick(id);
            continue;
        }
        if (!g_authorized[id] && now - g_joined[id] >= FG_GRACE) {
            kick_player(id, "authorization required"); continue;
        }
        if (g_authorized[id] && now - g_last_ok[id] >= FG_CHECK_TIMEOUT) {
            kick_player(id, "Auth unavailable"); continue;
        }
        if (g_sock[id] > 0) {
            if (socket_is_readable(g_sock[id], 0) > 0) {
                new reply[160];
                new n = socket_recv(g_sock[id], reply, charsmax(reply));
                close_socket(id);
                if (n > 0 && n < charsmax(reply)) {
                    reply[n] = 0;
                    handle_reply(id, reply, now);
                }
            } else if (now - g_sent[id] >= FG_RESPONSE_TIMEOUT) close_socket(id);
        }
        if (!g_kicking[id] && !g_authorized[id] && g_code[id][0] && now >= g_next_pair[id]) {
            client_print(id, print_console, "[FG] Pair code: %s", g_code[id]);
            g_next_pair[id] = now + FG_PAIR_REPEAT;
        }
        if (!g_kicking[id] && !g_sock[id] && now >= g_next[id]) start_request(id, now);
    }
}
