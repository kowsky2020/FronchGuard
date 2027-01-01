// Isolated fake-engine harness. Never link this file into Metamod.
#ifdef NDEBUG
#error Assertions must be enabled for this test
#endif
#define main fg_existing_hook_suite
#include "native_gate_hooks_check.cpp"
#undef main

int main(int argc, char **args) {
    assert(argc == 6);
    for (int i = 1; i < argc; ++i) {
        assert(args[i][0] >= '1' && args[i][0] <= '3' && args[i][1] == 0);
    }
    fg_discovery_auth_port = 31001;
    g_engfuncs.pfnIndexOfEdict = player_index;
    g_engfuncs.pfnPEntityOfEntIndex = get_player;
    g_engfuncs.pfnGetPlayerUserId = userid;
    g_engfuncs.pfnServerPrint = serverprint;
    g_engfuncs.pfnClientPrintf = clientprint;
    g_engfuncs.pfnCmd_Argv = argv;
    g_engfuncs.pfnServerCommand = servercommand;
    g_RehldsSvs = &server;
    for (int i = 1; i <= 3; ++i) {
        players[i].free = TRUE;
        server.clients[i-1].slot = i;
    }
    FG_ServerActivate(nullptr, 0, 3);
    connect_player(1, 11);
    connect_player(2, 12);
    int lost = args[1][0] - '0';
    assert(lost == 1 || lost == 2);
    int control = 3 - lost;
    std::string a = fg_queries[lost].id, b = fg_queries[control].id;
    assert(a != b && a.size() == 32 && b.size() == 32);
    frame(100);
    input(1, false);
    input(2, false);
    auth[a] = args[2][0] - '0';
    auth[b] = args[3][0] - '0';
    frame(104);
    input(1, true);
    input(2, true);
    assert(kicks.empty());
    auth[a] = args[4][0] - '0';
    auth[b] = args[5][0] - '0';
    frame(105);
    input(lost, false);
    input(control, true);
    assert(!FG_Mapped(lost) && FG_Mapped(control));
    assert(kicks.size() == 1);
    assert(kicks.front().find(lost == 1 ? "#11 " : "#12 ") != std::string::npos);
    frame(106);
    input(control, true);
    assert(kicks.size() == 1);
    return 0;
}
