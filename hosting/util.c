#include "hosting.h"

/* ---------- sha256 + hmac (assinatura do webhook do GitHub) ---------- */
static const uint32_t K[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha_block(uint32_t *h, const uint8_t *p) {
    uint32_t w[64], a, b, c, d, e, f, g, hh;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[i*4] << 24 | (uint32_t)p[i*4+1] << 16 | (uint32_t)p[i*4+2] << 8 | p[i*4+3]; // uint32_t: um byte >= 128 deslocado em int é comportamento indefinido
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}
void sha256(const uint8_t *in, size_t n, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    size_t i = 0;
    for (; i + 64 <= n; i += 64) sha_block(h, in + i);
    uint8_t t[128] = {0};
    size_t r = n - i;
    memcpy(t, in + i, r);
    t[r] = 0x80;
    size_t tl = r < 56 ? 64 : 128;
    uint64_t bits = (uint64_t)n * 8;
    for (int k = 0; k < 8; k++) t[tl - 1 - k] = bits >> (8 * k);
    sha_block(h, t);
    if (tl == 128) sha_block(h, t + 64);
    for (int k = 0; k < 8; k++) { out[k*4] = h[k] >> 24; out[k*4+1] = h[k] >> 16; out[k*4+2] = h[k] >> 8; out[k*4+3] = h[k]; }
}
void hmac_hex(const char *key, const uint8_t *msg, size_t n, char hex[65]) {
    uint8_t k[64] = {0}, d[32], *buf = malloc(64 + (n > 32 ? n : 32));
    size_t kl = strlen(key);
    if (kl > 64) sha256((const uint8_t *)key, kl, k); else memcpy(k, key, kl);
    for (int i = 0; i < 64; i++) buf[i] = k[i] ^ 0x36;
    memcpy(buf + 64, msg, n);
    sha256(buf, 64 + n, d);
    for (int i = 0; i < 64; i++) buf[i] = k[i] ^ 0x5c;
    memcpy(buf + 64, d, 32);
    sha256(buf, 96, d);
    free(buf);
    for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", d[i]);
}
int ct_eq(const char *a, const char *b) { // comparação em tempo constante
    size_t n = strlen(a); int d = n != strlen(b);
    for (size_t i = 0; i < n && !d; i++) d |= a[i] ^ b[i];
    return !d;
}
void b64(const char *in, char *out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t n = strlen(in), j = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint8_t)in[i] << 16 | (i + 1 < n ? (uint8_t)in[i+1] << 8 : 0) | (i + 2 < n ? (uint8_t)in[i+2] : 0);
        out[j++] = T[v >> 18 & 63]; out[j++] = T[v >> 12 & 63];
        out[j++] = i + 1 < n ? T[v >> 6 & 63] : '='; out[j++] = i + 2 < n ? T[v & 63] : '=';
    }
    out[j] = 0;
}
void rand_hex(char *o, int bytes) { // sem entropia boa não existe segredo seguro: aborta em vez de gerar zeros
    uint8_t r[32];
    for (int i = 0; i < bytes;) { ssize_t n = getrandom(r + i, bytes - i, 0); if (n <= 0) { perror("getrandom"); abort(); } i += n; }
    for (int i = 0; i < bytes; i++) sprintf(o + i * 2, "%02x", r[i]);
}

/* ---------- string builder / json ---------- */
void sb_add(sb *b, const char *s, size_t l) {
    if (b->n + l + 1 > b->cap) { b->cap = (b->n + l + 1) * 2 + 256; b->p = realloc(b->p, b->cap); }
    memcpy(b->p + b->n, s, l); b->n += l; b->p[b->n] = 0;
}
void sb_f(sb *b, const char *fmt, ...) {
    va_list a, a2; va_start(a, fmt); va_copy(a2, a);
    int l = vsnprintf(NULL, 0, fmt, a); va_end(a);
    if (b->n + l + 1 > b->cap) { b->cap = (b->n + l + 1) * 2 + 256; b->p = realloc(b->p, b->cap); }
    vsnprintf(b->p + b->n, l + 1, fmt, a2); va_end(a2); b->n += l;
}
void sb_str(sb *b, const char *s) {
    sb_add(b, "\"", 1);
    for (; *s; s++) {
        unsigned char ch = *s;
        if (ch == '"' || ch == '\\') { char t[2] = {'\\', ch}; sb_add(b, t, 2); }
        else if (ch == '\n') sb_add(b, "\\n", 2);
        else if (ch < 0x20) sb_f(b, "\\u%04x", ch);
        else sb_add(b, (char *)&ch, 1);
    }
    sb_add(b, "\"", 1);
}
// "chave":"valor" dentro de um JSON de resposta (curl/cloudflared); primeira ocorrência
int jfind(const char *js, const char *key, char *out, size_t cap) {
    char k[64]; snprintf(k, sizeof k, "\"%s\"", key);
    const char *p = strstr(js, k);
    out[0] = 0;
    if (!p || !(p = strchr(p + strlen(k), ':'))) return 0;
    while (*++p == ' ');
    if (*p != '"') return 0;
    size_t n = 0;
    for (p++; *p && *p != '"' && n + 1 < cap; p++) { if (*p == '\\' && p[1]) p++; out[n++] = *p; }
    out[n] = 0;
    return 1;
}

// início do array de "chave":[...] (tolera espaços) ou NULL; e "chave": true
const char *jarr(const char *js, const char *key) {
    char k[64]; snprintf(k, sizeof k, "\"%s\"", key);
    const char *p = strstr(js, k);
    if (!p) return NULL;
    p += strlen(k);
    while (*p == ' ' || *p == ':') p++;
    if (*p != '[') return NULL;
    for (p++; *p == ' '; p++);
    return *p == ']' ? NULL : p; // array vazio = nada achado (não deixa o jfind procurar um "id" mais adiante)
}
int jtrue(const char *js, const char *key) {
    char k[64]; snprintf(k, sizeof k, "\"%s\"", key);
    const char *p = strstr(js, k);
    if (!p) return 0;
    p += strlen(k);
    while (*p == ' ' || *p == ':') p++;
    return !strncmp(p, "true", 4);
}

/* ---------- arquivos / processos ---------- */
void dpath(char *o, size_t c, const char *fmt, ...) { // caminho dentro de data/
    char t[PATH_MAX]; va_list a; va_start(a, fmt); vsnprintf(t, sizeof t, fmt, a); va_end(a);
    snprintf(o, c, "%s/%s", cfg.data, t);
}
void mkdirp(const char *p) {
    char t[PATH_MAX]; snprintf(t, sizeof t, "%s", p);
    for (char *s = t + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(t, 0755); *s = '/'; }
    mkdir(t, 0755);
}
static int rm_cb(const char *p, const struct stat *s, int t, struct FTW *f) { (void)s; (void)t; (void)f; return remove(p); }
void rm_rf(const char *p) { nftw(p, rm_cb, 16, FTW_DEPTH | FTW_PHYS); }
int slurp(const char *p, char *out, size_t cap) {
    FILE *f = fopen(p, "r");
    if (!f) { out[0] = 0; return -1; }
    size_t n = fread(out, 1, cap - 1, f); out[n] = 0; fclose(f);
    return 0;
}
void spit(const char *p, const char *s) {
    char t[PATH_MAX + 8]; snprintf(t, sizeof t, "%s.tmp", p);
    FILE *f = fopen(t, "w");
    if (!f) return;
    fputs(s, f); fclose(f); rename(t, p);
}
int have(const char *bin) {
    const char *path = getenv("PATH");
    char t[PATH_MAX], *dup = strdup(path ? path : "/usr/bin:/bin"), *sv, *d;
    int ok = 0;
    for (d = strtok_r(dup, ":", &sv); d && !ok; d = strtok_r(NULL, ":", &sv)) {
        snprintf(t, sizeof t, "%s/%s", d, bin);
        ok = !access(t, X_OK);
    }
    free(dup);
    return ok;
}

/* Sandbox dos apps nativos e dos builds (Landlock, kernel >= 5.13): só enxergam o sistema (somente leitura), /tmp, /dev e a pasta do
   próprio app. Ficam de fora data/ (token da API, tokens do Cloudflare e do GitHub, senhas de banco), ~/.cloudflared, ~/.ssh e o resto
   do home. Também liga no_new_privs, então sudo/setuid não funcionam dentro do app. Sem Landlock o app roda como antes (e o log avisa). */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule 445
#define __NR_landlock_restrict_self 446
#endif
struct ll_attr { uint64_t handled; };
struct ll_rule { uint64_t allowed; int32_t parent_fd; } __attribute__((packed));
static void ll_allow(int rs, const char *path, uint64_t acc) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) return; // pasta que não existe nesta distro
    struct ll_rule r = {acc, fd};
    syscall(__NR_landlock_add_rule, rs, 1, &r, 0);
    close(fd);
}
int ll_abi(void) { return (int)syscall(__NR_landlock_create_ruleset, NULL, 0, 1); }
void sandbox_enter(const char *appdir) { // roda no filho, antes do exec
    int abi = ll_abi();
    uint64_t all = 0x1fff | (abi >= 2 ? 1ULL << 13 : 0) | (abi >= 3 ? 1ULL << 14 : 0), rd = 1 | 4 | 8; // exec, ler arquivo, ler pasta
    struct ll_attr at = {all};
    int rs = abi >= 1 ? (int)syscall(__NR_landlock_create_ruleset, &at, sizeof at, 0) : -1;
    static const char *ro[] = {"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt", "/sys", "/proc", "/run/systemd/resolve", "/var/lib", NULL};
    static const char *rw[] = {"/tmp", "/var/tmp", "/dev", NULL};
    if (rs >= 0) {
        for (int i = 0; ro[i]; i++) ll_allow(rs, ro[i], rd);
        for (int i = 0; rw[i]; i++) ll_allow(rs, rw[i], all);
        ll_allow(rs, appdir, all);
        if (!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) && !syscall(__NR_landlock_restrict_self, rs, 0)) { close(rs); return; }
        close(rs);
    }
    static const char m[] = "[hosting] aviso: sem sandbox (Landlock indisponivel neste kernel); o app roda com os mesmos acessos do servico\n";
    if (write(2, m, sizeof m - 1) < 0) {}
}

// Roda um programa e espera. Saída vai para o fd de log ou para o sb. Devolve o código de saída, -1 falha ao iniciar, -2 estourou o tempo.
int run(char *const *argv, const RunOpt *o) {
    int po[2] = {-1, -1}, pi[2] = {-1, -1};
    if ((o->out && pipe2(po, O_CLOEXEC)) || (o->in && pipe2(pi, O_CLOEXEC))) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (!pid) {
        setsid();
        int nul = open("/dev/null", O_RDWR);
        int out = o->out ? po[1] : o->fd >= 0 ? o->fd : nul;
        dup2(o->in ? pi[0] : nul, 0); dup2(out, 1); dup2(out, 2);
        if (o->cwd && chdir(o->cwd)) _exit(126);
        if (o->sandbox) sandbox_enter(o->sandbox);
        execvpe(argv[0], argv, o->env ? o->env : environ);
        _exit(127);
    }
    if (o->out) close(po[1]);
    if (o->in) { close(pi[0]); if (write(pi[1], o->in, strlen(o->in)) < 0) {} close(pi[1]); }
    time_t dl = time(NULL) + (o->to ? o->to : 600);
    int st = 0, code = -2;
    char buf[4096];
    for (;;) {
        if (o->out) {
            struct pollfd pf = {po[0], POLLIN, 0};
            if (poll(&pf, 1, 100) > 0) {
                ssize_t r = read(po[0], buf, sizeof buf);
                if (r > 0 && o->out->n < (1 << 18)) sb_add(o->out, buf, r);
            }
        } else nanosleep(&(struct timespec){0, 50000000}, NULL);
        if (waitpid(pid, &st, WNOHANG) == pid) { code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st); break; }
        if (time(NULL) > dl) { kill(-pid, SIGKILL); waitpid(pid, &st, 0); break; }
    }
    if (o->out) {
        fcntl(po[0], F_SETFL, O_NONBLOCK);
        ssize_t r;
        while ((r = read(po[0], buf, sizeof buf)) > 0 && o->out->n < (1 << 18)) sb_add(o->out, buf, r);
        close(po[0]);
    }
    return code;
}
// capture: roda e junta stdout+stderr em out
int capture(char *const *argv, sb *out, const char *in, int to) {
    RunOpt o = {.fd = -1, .out = out, .in = in, .to = to};
    return run(argv, &o);
}
void quiet(char *const *argv, int to) { sb o = {0}; capture(argv, &o, NULL, to); free(o.p); }
void trim(char *s) { size_t n = strlen(s); while (n && isspace((unsigned char)s[n-1])) s[--n] = 0; }
int valid_token(const char *t) { // tokens do GitHub/Cloudflare: letras, números e _-.~= ; nada que feche aspas ou quebre linha
    size_t n = strlen(t);
    if (!n || n > 120) return 0;
    for (; *t; t++) if (!isalnum((unsigned char)*t) && !strchr("_-.~=", *t)) return 0;
    return 1;
}
int valid_host(const char *h) {
    size_t n = strlen(h);
    if (n < 3 || n > 120 || !strchr(h, '.') || strstr(h, "..") || h[0] == '.' || h[0] == '-' || h[n-1] == '.' || h[n-1] == '-') return 0;
    for (; *h; h++) if (!islower((unsigned char)*h) && !isdigit((unsigned char)*h) && *h != '.' && *h != '-') return 0;
    return 1;
}
int reg_file(const char *p) { struct stat st; return !lstat(p, &st) && S_ISREG(st.st_mode); } // arquivo comum, nunca link simbólico
// valor entre aspas para um arquivo de configuração do curl (-K): sem controle (nada de nova diretiva) e com \ e " escapados
void cfq(sb *b, const char *s) {
    sb_add(b, "\"", 1);
    for (; *s; s++) {
        unsigned char ch = *s;
        if (ch < 0x20 || ch == 0x7f) continue;
        if (ch == '"' || ch == '\\') sb_add(b, "\\", 1);
        sb_add(b, (char *)&ch, 1);
    }
    sb_add(b, "\"", 1);
}

/* ---------- log de auditoria: data/audit.log, uma linha por ação: "época\tusuário\tip\tação\tdetalhe" ----------
   Quem criou, alterou, publicou, parou ou apagou app, banco, bucket e domínio; consultas SQL (só o tipo do comando, nunca o texto);
   deploys disparados pelo GitHub. Passou de 1 MB vira audit.log.1 (uma geração). Tabs e quebras de linha nos campos viram espaço. */
pthread_mutex_t aumx = PTHREAD_MUTEX_INITIALIZER;
void au_clean(char *o, size_t cap, const char *s) {
    size_t n = 0;
    for (; s && *s && n + 1 < cap; s++) o[n++] = ((unsigned char)*s < 0x20 || *s == 0x7f) ? ' ' : *s;
    o[n] = 0;
}
void audit(const char *user, const char *ip, const char *action, const char *fmt, ...) {
    char det[600] = "", d2[600], u[48], i[64], a[48], p[PATH_MAX], p1[PATH_MAX + 4], line[900];
    if (fmt) { va_list ap; va_start(ap, fmt); vsnprintf(det, sizeof det, fmt, ap); va_end(ap); }
    au_clean(d2, sizeof d2, det); au_clean(u, sizeof u, user && *user ? user : "-"); au_clean(i, sizeof i, ip && *ip ? ip : "-"); au_clean(a, sizeof a, action);
    int n = snprintf(line, sizeof line, "%lld\t%s\t%s\t%s\t%s\n", (long long)time(NULL), u, i, a, d2);
    if (n >= (int)sizeof line) { n = sizeof line - 1; line[n - 1] = '\n'; }
    dpath(p, sizeof p, "audit.log"); snprintf(p1, sizeof p1, "%s.1", p);
    pthread_mutex_lock(&aumx);
    struct stat st;
    if (!stat(p, &st) && st.st_size > AUDIT_MAX) rename(p, p1);
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) { if (write(fd, line, n) != n) { /* disco cheio: segue */ } close(fd); }
    pthread_mutex_unlock(&aumx);
}
