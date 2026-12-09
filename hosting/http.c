#include "hosting.h"

/* ---------- http ---------- */

static const char *status_text(int c) {
    switch (c) {
    case 200: return "OK"; case 400: return "Bad Request"; case 401: return "Unauthorized"; case 403: return "Forbidden";
    case 404: return "Not Found"; case 409: return "Conflict"; case 413: return "Payload Too Large"; case 503: return "Service Unavailable";
    default: return "Internal Server Error";
    }
}
int send_all(int fd, const char *p, size_t n) {
    while (n) { ssize_t r = send(fd, p, n, MSG_NOSIGNAL); if (r <= 0) return -1; p += r; n -= r; }
    return 0;
}
__thread int au_code;        // último status respondido nesta thread (a auditoria só grava o que deu certo)
__thread char au_det[400];   // detalhe da ação, preenchido pelo handler (nome, id...)
void au_note(const char *fmt, ...) { va_list ap; va_start(ap, fmt); vsnprintf(au_det, sizeof au_det, fmt, ap); va_end(ap); }
void reply(int c, int code, const char *ctype, const char *body, size_t n, const char *extra) {
    au_code = code;
    char h[768];
    int l = snprintf(h, sizeof h, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'\r\nConnection: close\r\n%s\r\n",
                     code, status_text(code), ctype, n, extra ? extra : "");
    if (send_all(c, h, l) == 0 && n) send_all(c, body, n);
}
void jerr(int c, int code, const char *msg) {
    sb b = {0};
    sb_add(&b, "{\"error\":", 9); sb_str(&b, msg); sb_add(&b, "}", 1);
    reply(c, code, "application/json", b.p, b.n, NULL);
    free(b.p);
}
void jok(int c) { reply(c, 200, "application/json", "{\"ok\":1}", 8, NULL); }
static void udec(char *o, const char *s, size_t n, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; i < n && j + 1 < cap; i++) {
        if (s[i] == '%' && i + 2 < n && isxdigit((unsigned char)s[i+1]) && isxdigit((unsigned char)s[i+2])) { char h[3] = {s[i+1], s[i+2], 0}; o[j++] = strtol(h, NULL, 16); i += 2; }
        else if (s[i] == '+') o[j++] = ' ';
        else o[j++] = s[i];
    }
    o[j] = 0;
}
int fget(const char *q, const char *key, char *out, size_t cap) {
    size_t kl = strlen(key);
    for (const char *p = q; p && *p;) {
        if (!strncmp(p, key, kl) && p[kl] == '=') { const char *v = p + kl + 1; udec(out, v, strcspn(v, "&"), cap); return 1; }
        p = strchr(p, '&'); if (p) p++;
    }
    out[0] = 0;
    return 0;
}
static const char *mime_of(const char *p) {
    const char *e = strrchr(p, '.');
    static const struct { const char *e, *m; } t[] = {{".html", "text/html; charset=utf-8"}, {".css", "text/css"}, {".js", "text/javascript"}, {".svg", "image/svg+xml"},
        {".png", "image/png"}, {".ico", "image/x-icon"}, {".woff2", "font/woff2"}, {NULL, NULL}};
    for (int i = 0; e && t[i].e; i++) if (!strcasecmp(e, t[i].e)) return t[i].m;
    return "application/octet-stream";
}
void serve_static(int c, const Req *rq) {
    char p[PATH_MAX * 2];
    const char *u = !strcmp(rq->path, "/") ? "/index.html" : rq->path;
    if (strstr(u, "..")) { jerr(c, 400, "caminho inválido"); return; }
    snprintf(p, sizeof p, "%s%s", cfg.web, u);
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || S_ISDIR(st.st_mode)) { if (fd >= 0) close(fd); jerr(c, 404, "não encontrado"); return; }
    char h[512];
    int l = snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %lld\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n", mime_of(p), (long long)st.st_size);
    if (!send_all(c, h, l)) { off_t off = 0; long long left = st.st_size; while (left > 0) { ssize_t r = sendfile(c, fd, &off, left); if (r <= 0) break; left -= r; } }
    close(fd);
}
// corpo inteiro numa área alocada (o chamador libera); NULL se grande demais ou incompleto
char *read_body(int c, const Req *rq, size_t max) {
    if (rq->clen < 0 || (size_t)rq->clen > max) return NULL;
    char *b = malloc(rq->clen + 1);
    size_t have = rq->extra_len < (size_t)rq->clen ? rq->extra_len : (size_t)rq->clen;
    memcpy(b, rq->extra, have);
    time_t dl = time(NULL) + 30; // prazo total: quem pinga um byte por vez não segura a conexão
    while (have < (size_t)rq->clen) {
        struct pollfd pf = {c, POLLIN, 0};
        int ms = (int)(dl - time(NULL)) * 1000;
        if (ms <= 0 || poll(&pf, 1, ms) <= 0) { free(b); return NULL; }
        ssize_t r = recv(c, b + have, rq->clen - have, 0);
        if (r <= 0) { free(b); return NULL; }
        have += r;
    }
    b[have] = 0;
    return b;
}

// grava o corpo da requisição (rq->clen bytes) em tmp, em streaming (nada fica na memória); 0 = ok, senão remove tmp
int body_to_file(int c, const Req *rq, const char *tmp) {
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    if (fd < 0) return -1;
    long long left = rq->clen; int bad = 0;
    size_t first = rq->extra_len < (size_t)left ? rq->extra_len : (size_t)left;
    if (first && write(fd, rq->extra, first) != (ssize_t)first) bad = 1;
    left -= first;
    static __thread char buf[65536];
    while (left > 0 && !bad) {
        ssize_t r = recv(c, buf, left < (long long)sizeof buf ? left : (long long)sizeof buf, 0);
        if (r <= 0 || write(fd, buf, r) != r) bad = 1; else left -= r;
    }
    close(fd);
    if (bad) { unlink(tmp); return -1; }
    return 0;
}

/* ---------- autenticação: pergunta ao homelabOS (porta 80 e a do gestor) quem é o dono do cookie e qual o papel ---------- */
static struct { char tok[33]; const char *user; time_t exp; } ac[16];
static char known[16][16]; static int known_adm[16]; // nomes já vistos (ponteiros estáveis para o resto do código) e se são administradores
pthread_mutex_t acmx = PTHREAD_MUTEX_INITIALIZER;
const char *intern(const char *u, int adm) { // acmx travado
    for (int i = 0; i < 16; i++) if (!strcmp(known[i], u)) { known_adm[i] = adm; return known[i]; }
    for (int i = 0; i < 16; i++) if (!known[i][0]) { snprintf(known[i], sizeof known[i], "%s", u); known_adm[i] = adm; return known[i]; }
    return NULL;
}
int is_admin(const char *me) {
    int r = 0;
    pthread_mutex_lock(&acmx);
    for (int i = 0; i < 16; i++) if (known[i][0] && !strcmp(known[i], me)) r = known_adm[i];
    pthread_mutex_unlock(&acmx);
    return r;
}
int native_ok(const char *me) { // comandos de build/início rodam no servidor: só o administrador e quem estiver em native_users=
    if (is_admin(me)) return 1;
    char l[sizeof cfg.native], *sv, *t; snprintf(l, sizeof l, "%s", cfg.native);
    for (t = strtok_r(l, ", ", &sv); t; t = strtok_r(NULL, ", ", &sv)) if (!strcasecmp(t, me)) return 1;
    return 0;
}
static int dash_me(int port, const char *tok, char *user, size_t cap, int *adm) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct timeval tv = {2, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    char req[200], buf[1024], role[16] = ""; size_t n = 0; int ok = 0;
    if (connect(s, (struct sockaddr *)&a, sizeof a)) { close(s); return 0; }
    int l = snprintf(req, sizeof req, "GET /api/me HTTP/1.1\r\nHost: localhost\r\nCookie: hl=%s\r\nConnection: close\r\n\r\n", tok);
    if (!send_all(s, req, l)) {
        ssize_t r;
        while (n < sizeof buf - 1 && (r = recv(s, buf + n, sizeof buf - 1 - n, 0)) > 0) n += r;
        buf[n] = 0;
        ok = strstr(buf, "\"ok\":1") && jfind(buf, "user", user, cap);
        jfind(buf, "role", role, sizeof role);
    }
    close(s);
    *adm = !strcmp(role, "admin");
    return ok;
}
/* Login pela própria Hospedagem, para quando ela abre num endereço sem o cookie do painel (admin_host, ou outra porta/host):
   repassa usuário, senha e 2FA ao /api/login do homelabOS (a primeira porta de dash_ports) e grava o mesmo token "hl"
   neste endereço. As contas, o bloqueio por tentativas e o log de logins continuam sendo os do painel (que recebe o IP
   do visitante em X-Forwarded-For e o usa com trust_proxy=1). logout: encerra a sessão no painel e apaga o cookie daqui. */
void dash_login(int c, const Req *rq, int logout) {
    char *body = NULL;
    if (!logout && !(body = read_body(c, rq, 1024))) { jerr(c, 400, "pedido inválido"); return; }
    size_t bl = body ? strlen(body) : 0;
    if (body && memchr(body, '\r', bl)) { free(body); jerr(c, 400, "pedido inválido"); return; }
    char tok[33] = "", ck[48] = "";
    if (hl_tok(rq->cookie, tok)) snprintf(ck, sizeof ck, "Cookie: hl=%s\r\n", tok);
    const char *sec = rq->admin_tunnel ? "; Secure" : "";
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct timeval tv = {6, 0}; // o painel espera 1 s antes de responder a uma senha errada
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(cfg.dash)), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    char req[1600], buf[4096]; size_t n = 0;
    int l = snprintf(req, sizeof req, "POST /api/%s HTTP/1.1\r\nHost: localhost\r\nX-Requested-With: homelabos\r\nX-Forwarded-For: %s\r\n%sContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     logout ? "logout" : "login", rq->ip, ck, bl, body ? body : "");
    free(body);
    if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof a) || l >= (int)sizeof req || send_all(s, req, l)) {
        if (s >= 0) close(s);
        if (logout) { char h[128]; snprintf(h, sizeof h, "Set-Cookie: hl=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0%s\r\n", sec); reply(c, 200, "application/json", "{\"ok\":1}", 8, h); }
        else jerr(c, 502, "O painel do servidor não respondeu. Tente de novo em instantes.");
        return;
    }
    ssize_t r;
    while (n < sizeof buf - 1 && (r = recv(s, buf + n, sizeof buf - 1 - n, 0)) > 0) n += r;
    close(s);
    buf[n] = 0;
    int code = 0; sscanf(buf, "HTTP/%*s %d", &code);
    char *he = strstr(buf, "\r\n\r\n"), *jb = he ? he + 4 : NULL;
    if (he) *he = 0;
    char nt[33] = "";
    const char *sc = strstr(buf, "\r\nSet-Cookie: hl=");
    if (sc && strspn(sc + 17, "0123456789abcdef") == 32) { memcpy(nt, sc + 17, 32); nt[32] = 0; }
    char h[160];
    if (logout) {
        snprintf(h, sizeof h, "Set-Cookie: hl=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0%s\r\n", sec);
        reply(c, 200, "application/json", "{\"ok\":1}", 8, h);
    } else if (code == 200 && nt[0]) {
        snprintf(h, sizeof h, "Set-Cookie: hl=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800%s\r\n", nt, sec);
        reply(c, 200, "application/json", "{\"ok\":1}", 8, h);
    } else if (code >= 400 && code < 500 && jb && *jb == '{') {
        reply(c, code, "application/json", jb, strlen(jb), NULL); // a mensagem do painel ("Usuário ou senha incorretos.", pedido do 2FA, espera)
    } else jerr(c, 502, "O painel do servidor deu uma resposta inesperada.");
}
/* token de API (para o MCP/automação): data/api_token, 0600. Header "Authorization: Bearer <token>" vale como o administrador (admin= no conf).
   Só chega aqui por /api/ na porta do painel (pelo túnel público só entra /hook/). */
static char api_tok[65];
void api_token_load(void) {
    char p[PATH_MAX]; dpath(p, sizeof p, "api_token");
    char b[96];
    if (!slurp(p, b, sizeof b)) { trim(b); if (strlen(b) >= 32) { snprintf(api_tok, sizeof api_tok, "%.64s", b); return; } }
    rand_hex(api_tok, 32);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) { if (write(fd, api_tok, strlen(api_tok)) < 0) { /* sem token persistido: vale só até reiniciar */ } close(fd); }
}
static int bearer_ok(const char *h) {
    if (strncasecmp(h, "Bearer ", 7) || !api_tok[0]) return 0;
    const char *t = h + 7; size_t n = strlen(api_tok), diff = strlen(t) ^ n;
    for (size_t i = 0; i < n; i++) diff |= (unsigned char)(t[i] ^ api_tok[i]); // comparação em tempo constante
    return diff == 0;
}
int user_ok(const char *u) { // nome seguro para virar "dono" gravado em disco
    size_t n = strlen(u);
    if (!n || n > 15 || !strcmp(u, "shared")) return 0;
    for (; *u; u++) if (!isalnum((unsigned char)*u) && !strchr("_-.", *u)) return 0;
    return 1;
}
int hl_tok(const char *cookie, char tok[33]) { // cookie "hl" com o nome exato (não vale "xhl=") e 32 hex; 0 se não houver
    for (const char *p = cookie; *p;) {
        while (*p == ' ' || *p == ';') p++;
        size_t n = strcspn(p, ";");
        if (n == 35 && !strncmp(p, "hl=", 3) && strspn(p + 3, "0123456789abcdef") == 32) { memcpy(tok, p + 3, 32); tok[32] = 0; return 1; }
        p += n;
    }
    return 0;
}
const char *auth(const Req *rq) {
    if (rq->authz[0]) {
        if (!bearer_ok(rq->authz)) return NULL;
        pthread_mutex_lock(&acmx); const char *u = intern(cfg.admin, 1); pthread_mutex_unlock(&acmx);
        return u;
    }
    char tok[33] = "";
    if (!hl_tok(rq->cookie, tok)) return NULL;
    pthread_mutex_lock(&acmx);
    for (int i = 0; i < 16; i++) if (ac[i].exp > time(NULL) && ct_eq(ac[i].tok, tok)) { const char *u = ac[i].user; pthread_mutex_unlock(&acmx); return u; }
    pthread_mutex_unlock(&acmx);
    char ports[64], *sv, *pt, user[32] = "";
    snprintf(ports, sizeof ports, "%s", cfg.dash);
    for (pt = strtok_r(ports, ",", &sv); pt; pt = strtok_r(NULL, ",", &sv)) {
        int adm = 0;
        if (!dash_me(atoi(pt), tok, user, sizeof user, &adm)) continue;
        for (char *c = user; *c; c++) *c = tolower((unsigned char)*c);
        if (!user_ok(user)) continue;
        pthread_mutex_lock(&acmx);
        const char *u = intern(user, adm);
        if (u) {
            int slot = 0;
            for (int k = 0; k < 16; k++) if (ac[k].exp < ac[slot].exp) slot = k;
            memcpy(ac[slot].tok, tok, 33); ac[slot].user = u; ac[slot].exp = time(NULL) + 20;
        }
        pthread_mutex_unlock(&acmx);
        return u;
    }
    return NULL;
}

/* Interpreta o cabeçalho já recebido (buf termina em "\r\n\r\n", he aponta para ele). rq->ip e rq->loop vêm da conexão.
   Separado da rede para o fuzzer (fuzz/). */
int parse_head(char *buf, char *he, size_t len, Req *rq) {
    rq->extra = he + 4; rq->extra_len = buf + len - (he + 4);
    *he = 0;
    char target[2600];
    if (sscanf(buf, "%7s %2599s", rq->method, target) != 2) return -1;
    char *qm = strchr(target, '?');
    if (qm) { *qm++ = 0; snprintf(rq->query, sizeof rq->query, "%s", qm); }
    udec(rq->path, target, strlen(target), sizeof rq->path);
    int cl_seen = 0;
    for (char *l = strstr(buf, "\r\n"); l; l = strstr(l, "\r\n")) { // l já passou do \r\n anterior: buscar de l (l + 2 pulava o fim numa linha de 1 caractere)
        l += 2;
        const char *v;
#define HDR(name, dst) if (!strncasecmp(l, name ":", sizeof name)) { v = l + sizeof name; while (*v == ' ') v++; snprintf(dst, sizeof dst, "%.*s", (int)strcspn(v, "\r\n"), v); }
        HDR("cookie", rq->cookie) else HDR("x-requested-with", rq->xhr) else HDR("x-hub-signature-256", rq->sig) else HDR("x-github-event", rq->event) else HDR("authorization", rq->authz) else HDR("range", rq->range) else HDR("host", rq->host)
        else if (!strncasecmp(l, "cf-connecting-ip:", 17) || !strncasecmp(l, "cf-ray:", 7)) {
            rq->public = 1;
            if (rq->loop && !strncasecmp(l, "cf-connecting-ip:", 17)) { const char *v = l + 17 + strspn(l + 17, " "); size_t n = strspn(v, "0123456789abcdefABCDEF:."); if (n && n < sizeof rq->ip) { snprintf(rq->ip, sizeof rq->ip, "%.*s", (int)n, v); rq->cfip = 1; } }
        }
        else if (cfg.behind_proxy && rq->loop && !strncasecmp(l, "x-forwarded-for:", 16)) { // atrás do proxy reverso local: o último endereço é o que ele viu
            size_t ll = strcspn(l, "\r\n"); const char *e = l + ll, *v = memrchr(l + 16, ',', ll - 16);
            v = v ? v + 1 : l + 16; while (v < e && *v == ' ') v++;
            size_t n = strspn(v, "0123456789abcdefABCDEF:.");
            if (n && n < sizeof rq->ip && v + n <= e) snprintf(rq->ip, sizeof rq->ip, "%.*s", (int)n, v);
        }
        else if (!cfg.behind_proxy && (!strncasecmp(l, "x-forwarded-for:", 16) || !strncasecmp(l, "forwarded:", 10) || !strncasecmp(l, "x-real-ip:", 10) || !strncasecmp(l, "x-forwarded-host:", 17))) rq->public = 1;
        else if (!strncasecmp(l, "content-length:", 15)) { long long v = atoll(l + 15); if (cl_seen && v != rq->clen) rq->chunked = 1; /* duplicado e divergente: inválido */ rq->clen = v; cl_seen = 1; }
        else if (!strncasecmp(l, "transfer-encoding:", 18)) rq->chunked = 1; // corpo em pedaços não é suportado: nunca tratar como corpo vazio
    }
    if (rq->chunked) rq->clen = -1;
    /* admin_host: o cloudflared deste servidor (conexão de 127.x com Cf-Connecting-Ip) pedindo exatamente esse endereço
       abre o painel, com o login próprio (dash_login). Qualquer outro pedido pela internet continua só no /hook/. */
    if (rq->public && rq->loop && rq->cfip && cfg.admin_host[0] && !strcasecmp(rq->host, cfg.admin_host)) { rq->public = 0; rq->admin_tunnel = 1; }
    return 0;
}

int nconn; // conexões abertas no painel (limite no main)
void *conn_thread(void *arg) {
    int c = (int)(intptr_t)arg;
    struct timeval tv = {5, 0}; // cabeçalho: no máximo 10 s no total (slowloris); depois o prazo de cada recv sobe
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char buf[16384];
    size_t len = 0;
    char *he;
    time_t t_hdr = time(NULL) + 10;
    while (!(he = memmem(buf, len, "\r\n\r\n", 4))) {
        if (len >= sizeof buf || time(NULL) > t_hdr) goto done;
        ssize_t r = recv(c, buf + len, sizeof buf - len, 0);
        if (r <= 0) goto done;
        len += r;
    }
    tv.tv_sec = 60; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    Req rq = {0};
    struct sockaddr_in pa; socklen_t pl = sizeof pa;
    if (!getpeername(c, (struct sockaddr *)&pa, &pl)) { inet_ntop(AF_INET, &pa.sin_addr, rq.ip, sizeof rq.ip); rq.loop = (ntohl(pa.sin_addr.s_addr) >> 24) == 127; }
    if (parse_head(buf, he, len, &rq)) goto done;
    route(c, &rq);
done:
    close(c);
    __atomic_fetch_sub(&nconn, 1, __ATOMIC_RELAXED);
    return NULL;
}
