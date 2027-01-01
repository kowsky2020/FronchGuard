#include <amxmodx>

new g_enabled;
new Float:g_last_send[33];
new bool:g_sent[33];

public plugin_init() {
    register_plugin("FronchGuard Memory Transport LAB", "0.2.3d2b.3b-m1", "FronchGuard");
    g_enabled = register_cvar("fg_mem_lab", "0");
    register_srvcmd("fg_mem_probe", "send_public_probe");
    log_amx("FG-MEM: diagnostic only; disabled by default; LAN only");
}

public client_putinserver(id) {
    g_sent[id] = false;
    g_last_send[id] = 0.0;
}

public send_public_probe() {
    if (!get_pcvar_num(g_enabled) || get_cvar_num("sv_lan") != 1) {
        server_print("FG-MEM: disabled or not LAN");
        return PLUGIN_HANDLED;
    }
    if (read_argc() != 2) {
        server_print("Usage: fg_mem_probe <userid>");
        return PLUGIN_HANDLED;
    }
    new arg[16];
    read_argv(1, arg, charsmax(arg));
    new uid = str_to_num(arg), target = 0;
    if (uid > 0) {
        for (new id = 1; id <= get_maxplayers(); id++) {
            if (is_user_connected(id) && !is_user_bot(id) && !is_user_hltv(id) && get_user_userid(id) == uid) {
                target = id;
                break;
            }
        }
    }
    if (!target) {
        server_print("FG-MEM: no matching human userid");
        return PLUGIN_HANDLED;
    }
    new Float:now = get_gametime();
    if (g_sent[target] && now - g_last_send[target] < 3.0) {
        server_print("FG-MEM: rate limited");
        return PLUGIN_HANDLED;
    }
    g_sent[target] = true;
    g_last_send[target] = now;
    // Public, non-secret diagnostic marker; NOT a credential, NOT a CSPRNG.
    new marker[33];
    formatex(marker, charsmax(marker), "%08d%08d%08d%08d", random_num(10000000, 99999999), random_num(10000000, 99999999), random_num(10000000, 99999999), random_num(10000000, 99999999));
    client_print(target, print_console, "FGMEMLAB1:%s:END", marker);
    server_print("FG-MEM SENT userid=%d marker=%s (public diagnostic only)", uid, marker);
    return PLUGIN_HANDLED;
}
