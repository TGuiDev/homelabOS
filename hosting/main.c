#include "hosting.h"

static void on_sig(int s) { (void)s; quit = 1; }

int main(int argc, char **argv) {
    if (argc == 2 && (!strcmp(argv[1], "--version") || !strcmp(argv[1], "-v"))) { printf("hosting %s\n", HL_VERSION); return 0; }
    cfg_load(argc > 2 && !strcmp(argv[1], "-c") ? argv[2] : "hosting.conf");
    umask(077); // tudo o que o hosting cria é só do dono (tokens, logs, estatísticas, código dos apps)
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = {.sa_handler = on_sig}; sigaction(SIGTERM, &sa, NULL); sigaction(SIGINT, &sa, NULL);
    if (!getenv("XDG_RUNTIME_DIR")) { char t[48]; snprintf(t, sizeof t, "/run/user/%d", (int)getuid()); setenv("XDG_RUNTIME_DIR", t, 0); } // podman rootless
    char p[PATH_MAX];
    dpath(p, sizeof p, "apps"); mkdirp(p); dpath(p, sizeof p, "dbs"); mkdirp(p);
    chmod(cfg.data, 0700);
    dom_load(); db_load_all(); bk_load_all(); api_token_load();
    { char pf[PATH_MAX]; dpath(pf, sizeof pf, "pgpass"); setenv("PGPASSFILE", pf, 1); } // só o caminho; a senha está no arquivo (0600, fora do sandbox)
    pthread_mutex_lock(&acmx); intern(cfg.admin, 1); pthread_mutex_unlock(&acmx);
    if (!user_ok(cfg.admin)) { fprintf(stderr, "admin=%s inválido\n", cfg.admin); return 1; }
    dpath(p, sizeof p, "apps");
    DIR *d = opendir(p);
    for (struct dirent *de; d && (de = readdir(d));) if (de->d_name[0] != '.') app_load(de->d_name);
    if (d) closedir(d);
    dpath(p, sizeof p, "settings.conf"); { char b[200]; if (!slurp(p, b, sizeof b)) { char *h = strstr(b, "hook_host="); if (h) { snprintf(hook_host, sizeof hook_host, "%s", h + 10); hook_host[strcspn(hook_host, "\r\n")] = 0; } } }
    dpath(p, sizeof p, "tunnel.id"); slurp(p, tunnel_id, sizeof tunnel_id); trim(tunnel_id);
    tools.git = have("git"); tools.podman = have("podman"); tools.cloudflared = have("cloudflared"); // o resto (bancos) a thread prober preenche

    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used && !apps[i].iport) { apps[i].iport = pick_iport(); app_save(&apps[i]); } // apps criados antes do proxy
    pthread_mutex_unlock(&gmx);

    pthread_t t;
    pthread_create(&t, NULL, prober, NULL); pthread_detach(t);
    pthread_create(&t, NULL, proxy_mgr, NULL); pthread_detach(t);
    pthread_create(&t, NULL, stats_thread, NULL); pthread_detach(t);
    pthread_create(&t, NULL, supervisor, NULL); pthread_detach(t);
    pthread_create(&t, NULL, poller, NULL); pthread_detach(t);

    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(cfg.port)};
    if (inet_pton(AF_INET, cfg.bind, &a.sin_addr) != 1) { fprintf(stderr, "bind=%s não é um endereço IPv4\n", cfg.bind); return 1; }
    int bound = -1;
    for (int tr = 0; tr < 40 && bound; tr++) { bound = bind(s, (struct sockaddr *)&a, sizeof a); if (bound) usleep(250000); } // reinício: a instância anterior pode estar saindo
    if (bound || listen(s, 64)) { perror("bind/listen"); return 1; }
    fprintf(stderr, "hosting %s em http://%s:%d (dados: %s)\n", HL_VERSION, cfg.bind, cfg.port, cfg.data);
    fprintf(stderr, "sandbox dos apps nativos: %s\n", !cfg.sandbox ? "desligado (sandbox=0)" : ll_abi() >= 1 ? "ativo (Landlock)" : "INDISPONÍVEL neste kernel: apps nativos têm os mesmos acessos do serviço");

    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 512 * 1024);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    while (!quit) {
        int c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) continue;
        if (__atomic_add_fetch(&nconn, 1, __ATOMIC_RELAXED) > 128 || pthread_create(&t, &at, conn_thread, (void *)(intptr_t)c)) {
            __atomic_fetch_sub(&nconn, 1, __ATOMIC_RELAXED);
            close(c);
        }
    }
    for (int i = 0; i < 20; i++) sleep(1); // o supervisor encerra o processo (exit) depois de derrubar os apps; isto é só o limite
    return 0;
}
