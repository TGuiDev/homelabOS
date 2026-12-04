#include "hosting.h"

/* --- proxy --- */
typedef struct { char id[32]; int port, iport, expose, fd; volatile int stop; } Lis; // iport muda no lugar (troca sem downtime): ler com __atomic
typedef struct { char id[32]; int iport, c; struct in_addr peer; } PxCtx;
static Lis *lis[MAXAPP];
static int pxconn;

static const char *PX_502_BODY = "<!doctype html><meta charset=utf-8><title>Indisponível</title><body style=\"font:16px sans-serif;padding:3em\"><h1>Aplicação indisponível</h1>";
static void px_502(int c) {
    char h[256];
    int n = snprintf(h, sizeof h, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", strlen(PX_502_BODY));
    if (send_all(c, h, n) == 0) send_all(c, PX_502_BODY, strlen(PX_502_BODY));
}
static int hdr_is(const char *l, const char *name) { size_t n = strlen(name); return !strncasecmp(l, name, n) && l[n] == ':'; }
static void hdr_val(const char *l, char *dst, size_t cap) { const char *v = strchr(l, ':') + 1; while (*v == ' ') v++; snprintf(dst, cap, "%.*s", (int)strcspn(v, "\r\n"), v); }

// Copia o Cookie do visitante para o app SEM o cookie de sessão do painel ("hl"): cookies não isolam portas, então o navegador manda
// o "hl" do administrador para qualquer app deste IP; sem este filtro o dono do app roubaria a sessão.
static void ck_strip(sb *up, const char *l, size_t ll) {
    const char *v = strchr(l, ':') + 1, *end = l + ll;
    sb kept = {0};
    while (v < end) {
        while (v < end && (*v == ' ' || *v == ';')) v++;
        const char *e = memchr(v, ';', end - v); if (!e) e = end;
        size_t nl = strcspn(v, "=;"); if ((const char *)v + nl > e) nl = e - v;
        if (!(nl == 2 && !strncasecmp(v, "hl", 2)) && e > v) { if (kept.n) sb_add(&kept, "; ", 2); sb_add(&kept, v, e - v); }
        v = e;
    }
    if (kept.n) { LIT(up, "Cookie: "); sb_add(up, kept.p, kept.n); LIT(up, "\r\n"); }
    free(kept.p);
}
/* Proxy contador: lê o cabeçalho do visitante (buf termina em "\r\n\r\n" em he) para as estatísticas e monta em `up` a requisição
   que vai para o app (sem o cookie do painel, sem Connection/Keep-Alive, com X-Forwarded-For). Separado para o fuzzer (fuzz/). */
int px_head(char *buf, char *he, size_t len, struct in_addr pa, Hit *h, sb *up, int *upg) {
    char cfip[64] = "", target[400] = "", cc[16] = "";
    int has_xff = 0;
    size_t headlen = he + 4 - buf;
    *he = 0; // a primeira passada trata o cabeçalho como texto
    if (sscanf(buf, "%11s %399s", h->method, target) != 2) return -1;
    snprintf(h->path, sizeof h->path, "%s", target);
    for (char *l = strstr(buf, "\r\n"); l; l = strstr(l, "\r\n")) { // l já passou do \r\n anterior: buscar de l (l + 2 pulava o fim numa linha de 1 caractere)
        l += 2;
        if (hdr_is(l, "user-agent")) hdr_val(l, h->ua, sizeof h->ua);
        else if (hdr_is(l, "referer")) hdr_val(l, h->ref, sizeof h->ref);
        else if (hdr_is(l, "host")) hdr_val(l, h->host, sizeof h->host);
        else if (hdr_is(l, "cf-connecting-ip")) hdr_val(l, cfip, sizeof cfip);
        else if (hdr_is(l, "cf-ipcountry")) { hdr_val(l, cc, sizeof cc); }
        else if (hdr_is(l, "x-forwarded-for")) has_xff = 1;
        else if (hdr_is(l, "upgrade")) *upg = 1;
    }
    char peer[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &pa, peer, sizeof peer);
    // CF-Connecting-IP só vale vindo do cloudflared (loopback) e só com cara de endereço
    int loop = (ntohl(pa.s_addr) >> 24) == 127;
    snprintf(h->ip, sizeof h->ip, "%s", loop && cfip[0] && strspn(cfip, "0123456789abcdefABCDEF.:") == strlen(cfip) ? cfip : peer);
    if (strlen(cc) == 2 && strcmp(cc, "XX") && strcmp(cc, "T1")) { h->country[0] = toupper((unsigned char)cc[0]); h->country[1] = toupper((unsigned char)cc[1]); }
    // monta a requisição para o app: tira Connection/Keep-Alive (exceto em Upgrade) e fecha a conexão ao fim
    sb_f(up, "%.*s\r\n", (int)strcspn(buf, "\r\n"), buf); // primeira linha (método, alvo, versão)
    for (char *l = strstr(buf, "\r\n"); l; ) {
        l += 2;
        char *nx = strstr(l, "\r\n");
        size_t ll = nx ? (size_t)(nx - l) : strlen(l);
        if (ll && hdr_is(l, "cookie")) { ck_strip(up, l, ll); l = nx; continue; }
        if (ll && !(!*upg && (hdr_is(l, "connection") || hdr_is(l, "proxy-connection") || hdr_is(l, "keep-alive")))) { sb_add(up, l, ll); LIT(up, "\r\n"); }
        l = nx;
    }
    if (!*upg) LIT(up, "Connection: close\r\n");
    if (!has_xff && !cfip[0]) sb_f(up, "X-Forwarded-For: %s\r\n", peer);
    LIT(up, "\r\n");
    size_t extra = len - headlen;
    if (extra) sb_add(up, buf + headlen, extra);
    h->bin = extra;
    return 0;
}
static void *px_conn(void *arg) {
    PxCtx *x = arg; int c = x->c, u = -1;
    struct timeval tv = {5, 0}; // cabeçalho: no máximo 10 s no total (slowloris)
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char *buf = malloc(16384), *rb = malloc(16384);
    size_t len = 0; char *he;
    time_t t_hdr = time(NULL) + 10;
    if (!buf || !rb) goto done;
    while (!(he = memmem(buf, len, "\r\n\r\n", 4))) {
        if (time(NULL) > t_hdr) goto done;
        if (len >= 16384) { { const char *e431 = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; send_all(c, e431, strlen(e431)); } goto done; }
        ssize_t r = recv(c, buf + len, 16384 - len, 0);
        if (r <= 0) goto done;
        len += r;
    }
    tv.tv_sec = 30; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    Hit h = {0};
    int upg = 0;
    sb up = {0};
    if (px_head(buf, he, len, x->peer, &h, &up, &upg)) { free(up.p); goto done; }
    u = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(x->iport), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct timeval ct = {3, 0};
    setsockopt(u, SOL_SOCKET, SO_SNDTIMEO, &ct, sizeof ct);
    if (u < 0 || connect(u, (struct sockaddr *)&a, sizeof a) || send_all(u, up.p, up.n)) {
        px_502(c);
        h.status = 502; clock_gettime(CLOCK_MONOTONIC, &t1);
        h.ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        free(up.p);
        stats_record(x->id, &h);
        goto done;
    }
    free(up.p);
    int got = 0, cdone = 0, idle = upg ? 3600000 : 120000;
    for (;;) {
        struct pollfd p[2] = {{cdone ? -1 : c, POLLIN, 0}, {u, POLLIN, 0}};
        if (poll(p, 2, idle) <= 0) break;
        if (p[1].revents) {
            ssize_t n = recv(u, rb, 16384, 0);
            if (n <= 0) break;
            if (!got) {
                got = 1; clock_gettime(CLOCK_MONOTONIC, &t1);
                h.ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
                if (n >= 12 && !strncmp(rb, "HTTP/", 5)) h.status = atoi(rb + 9);
            }
            if (send_all(c, rb, n)) break;
            h.bout += n;
        }
        if (!cdone && p[0].revents) {
            ssize_t n = recv(c, rb, 16384, 0);
            if (n <= 0) { cdone = 1; shutdown(u, SHUT_WR); }
            else { if (send_all(u, rb, n)) break; h.bin += n; }
        }
    }
    if (!got) { clock_gettime(CLOCK_MONOTONIC, &t1); h.ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000; }
    if (h.status >= 100 && h.status < 200) h.status = 200; // 101 Switching Protocols (WebSocket) é sucesso
    stats_record(x->id, &h);
done:
    if (u >= 0) close(u);
    close(c); free(buf); free(rb); free(x);
    __atomic_fetch_sub(&pxconn, 1, __ATOMIC_RELAXED);
    return NULL;
}
static void *lis_thread(void *arg) {
    Lis *L = arg;
    pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 256 * 1024); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    while (!L->stop && !quit) {
        struct pollfd p = {L->fd, POLLIN, 0};
        if (poll(&p, 1, 200) <= 0) continue;
        struct sockaddr_in pa; socklen_t pl = sizeof pa;
        int c = accept4(L->fd, (struct sockaddr *)&pa, &pl, SOCK_CLOEXEC);
        if (c < 0) continue;
        PxCtx *x = malloc(sizeof *x); pthread_t t;
        if (!x || __atomic_add_fetch(&pxconn, 1, __ATOMIC_RELAXED) > 512) { if (x) __atomic_fetch_sub(&pxconn, 1, __ATOMIC_RELAXED); free(x); close(c); continue; }
        snprintf(x->id, sizeof x->id, "%s", L->id); x->iport = __atomic_load_n(&L->iport, __ATOMIC_RELAXED); x->c = c; x->peer = pa.sin_addr;
        if (pthread_create(&t, &at, px_conn, x)) { __atomic_fetch_sub(&pxconn, 1, __ATOMIC_RELAXED); free(x); close(c); }
    }
    close(L->fd); free(L);
    return NULL;
}
// uma thread por app com porta; reconcilia a cada 0,5 s (app novo, porta ou exposição mudada, app apagado)
void *proxy_mgr(void *arg) {
    (void)arg;
    while (!quit) {
        struct { char id[32]; int port, iport, expose; } w[MAXAPP]; int nw = 0;
        pthread_mutex_lock(&gmx);
        for (int i = 0; i < MAXAPP; i++) if (apps[i].used && apps[i].port > 0 && apps[i].iport > 0) {
            snprintf(w[nw].id, sizeof w[nw].id, "%s", apps[i].id); w[nw].port = apps[i].port; w[nw].iport = apps[i].iport; w[nw].expose = apps[i].expose; nw++;
        }
        pthread_mutex_unlock(&gmx);
        for (int i = 0; i < MAXAPP; i++) if (lis[i]) {
            int keep = 0;
            for (int k = 0; k < nw; k++) if (!strcmp(w[k].id, lis[i]->id) && w[k].port == lis[i]->port && w[k].expose == lis[i]->expose) {
                keep = 1; // só a porta interna mudou (deploy novo): a escuta pública continua aberta e as conexões novas vão para a porta nova
                if (w[k].iport != lis[i]->iport) __atomic_store_n(&lis[i]->iport, w[k].iport, __ATOMIC_RELAXED);
            }
            if (!keep) { lis[i]->stop = 1; lis[i] = NULL; }
        }
        for (int k = 0; k < nw; k++) {
            int have_l = 0, slot = -1;
            for (int i = 0; i < MAXAPP; i++) { if (lis[i] && !strcmp(lis[i]->id, w[k].id)) have_l = 1; if (!lis[i] && slot < 0) slot = i; }
            if (have_l || slot < 0) continue;
            int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(w[k].port), .sin_addr.s_addr = w[k].expose ? INADDR_ANY : htonl(INADDR_LOOPBACK)};
            if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 128)) { if (fd >= 0) close(fd); continue; } // porta ainda ocupada (antigo proxy fechando): tenta no próximo ciclo
            Lis *L = calloc(1, sizeof *L); pthread_t t;
            snprintf(L->id, sizeof L->id, "%s", w[k].id); L->port = w[k].port; L->iport = w[k].iport; L->expose = w[k].expose; L->fd = fd;
            if (pthread_create(&t, NULL, lis_thread, L)) { close(fd); free(L); continue; }
            pthread_detach(t); lis[slot] = L;
        }
        nanosleep(&(struct timespec){0, 500000000}, NULL);
    }
    return NULL;
}
