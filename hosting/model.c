#include "hosting.h"

/* ---------- config ---------- */
struct Cfg cfg = {.port = 8430, .sandbox = 1, .bind = "127.0.0.1", .admin = "admin", .web = "web", .data = "data", .dash = "80,8081", .tunnel = "hosting", .health = 60,
                  .git_base = "https://github.com/", .cf_api = "https://api.cloudflare.com/client/v4"};

void cfg_load(const char *file) {
    FILE *f = fopen(file, "r");
    if (!f) return;
    char l[PATH_MAX + 64];
    while (fgets(l, sizeof l, f)) {
        l[strcspn(l, "\r\n")] = 0;
        char *v = strchr(l, '=');
        if (l[0] == '#' || !v) continue;
        *v++ = 0;
#define S(k, dst) if (!strcmp(l, k)) snprintf(dst, sizeof dst, "%s", v)
        S("web", cfg.web); S("data", cfg.data); S("dash_ports", cfg.dash); S("tunnel", cfg.tunnel);
        S("git_base", cfg.git_base); S("cf_api", cfg.cf_api);
        S("bind", cfg.bind); S("admin", cfg.admin); S("native_users", cfg.native); S("cert_domain", cfg.cert_domain);
        S("admin_host", cfg.admin_host); S("panel_url", cfg.panel_url);
        if (!strcmp(l, "port")) cfg.port = atoi(v);
        if (!strcmp(l, "sandbox")) cfg.sandbox = atoi(v);
        if (!strcmp(l, "behind_proxy")) cfg.behind_proxy = atoi(v);
        if (!strcmp(l, "health_timeout")) cfg.health = atoi(v);
    }
    fclose(f);
}

/* ---------- modelo ---------- */
// dono: o nome do usuário ou "shared". Privado = só o dono vê e edita; shared = todos os usuários do painel.
int can(const char *me, const char *owner) { return !strcmp(owner, "shared") || !strcmp(owner, me); }

App apps[MAXAPP];
Db dbs[MAXDB];
Domain doms[MAXDOM];
Bucket bks[MAXBK];
pthread_mutex_t gmx = PTHREAD_MUTEX_INITIALIZER, build_mx = PTHREAD_MUTEX_INITIALIZER;
char hook_host[128], tunnel_id[48];
int tunnel_dirty = 1, tunnel_up;
struct Tools tools;
volatile sig_atomic_t quit;

void clean1(char *s) { for (; *s; s++) if (*s == '\r' || *s == '\n') *s = ' '; }
void slug(const char *in, char *out, size_t cap, char sep) {
    size_t n = 0;
    for (; *in && n + 1 < cap; in++) {
        if (isalnum((unsigned char)*in)) out[n++] = tolower((unsigned char)*in);
        else if (n && out[n-1] != sep) out[n++] = sep;
    }
    while (n && out[n-1] == sep) n--;
    out[n] = 0;
}

int kvs(const char *l, const char *k, char *d, size_t n) {
    size_t kl = strlen(k);
    if (strncmp(l, k, kl) || l[kl] != '=') return 0;
    snprintf(d, n, "%s", l + kl + 1);
    return 1;
}
int kvn(const char *l, const char *k, long long *v) {
    char t[32];
    if (!kvs(l, k, t, sizeof t)) return 0;
    *v = atoll(t); return 1;
}

App *app_find(const char *id) {
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used && !strcmp(apps[i].id, id)) return &apps[i];
    return NULL;
}
Db *db_find(const char *id) {
    for (int i = 0; i < MAXDB; i++) if (dbs[i].used && !strcmp(dbs[i].id, id)) return &dbs[i];
    return NULL;
}
void app_dir(char *o, size_t c, const char *id) { dpath(o, c, "apps/%s", id); }

void app_save(App *a) { // chamar travado
    char p[PATH_MAX], d[PATH_MAX];
    app_dir(d, sizeof d, a->id); mkdirp(d);
    snprintf(p, sizeof p, "%s/app.conf", d);
    sb b = {0};
    sb_f(&b, "name=%s\nowner=%s\nrepo=%s\nbranch=%s\ntoken=%s\nbuild=%s\nstart=%s\nruntime=%s\nhost=%s\ndb=%s\nbucket=%s\nsecret=%s\nvolume=%s\n", a->name, a->owner, a->repo, a->branch, a->token, a->build, a->start, a->runtime, a->host, a->db, a->bucket, a->secret, a->volume);
    sb_f(&b, "port=%d\niport=%d\ncport=%d\nmem=%d\nautodeploy=%d\nwant=%d\nexpose=%d\ncommit=%s\nmsg=%s\ndeployed=%lld\nrt=%s\nlast=%s\nupname=%s\nnat=%d\nrel=%lld\nhold=%d\n", a->port, a->iport, a->cport, a->mem, a->autodeploy, a->want, a->expose, a->commit, a->msg, (long long)a->deployed, a->rt, a->last, a->upname, a->nat, a->rel, a->hold);
    for (char *s = a->env; *s;) { size_t n = strcspn(s, "\n"); sb_add(&b, "env=", 4); sb_add(&b, s, n); sb_add(&b, "\n", 1); s += n + (s[n] ? 1 : 0); }
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600); // guarda token do GitHub: só o dono lê
    if (fd >= 0) { if (write(fd, b.p, b.n) < 0) {} close(fd); }
    free(b.p);
}
void app_load(const char *id) {
    App *a = NULL;
    for (int i = 0; i < MAXAPP && !a; i++) if (!apps[i].used) a = &apps[i];
    if (!a) return;
    memset(a, 0, sizeof *a);
    a->nat = 1; // app antigo (sem a chave nat) fica como estava
    snprintf(a->id, sizeof a->id, "%s", id);
    char p[PATH_MAX], l[2200];
    dpath(p, sizeof p, "apps/%s/app.conf", id);
    FILE *f = fopen(p, "r");
    if (!f) return;
    long long v;
    while (fgets(l, sizeof l, f)) {
        l[strcspn(l, "\r\n")] = 0;
        if (kvs(l, "name", a->name, sizeof a->name) || kvs(l, "owner", a->owner, sizeof a->owner) || kvs(l, "repo", a->repo, sizeof a->repo) ||
            kvs(l, "branch", a->branch, sizeof a->branch) || kvs(l, "token", a->token, sizeof a->token) || kvs(l, "build", a->build, sizeof a->build) ||
            kvs(l, "start", a->start, sizeof a->start) || kvs(l, "runtime", a->runtime, sizeof a->runtime) || kvs(l, "host", a->host, sizeof a->host) ||
            kvs(l, "db", a->db, sizeof a->db) || kvs(l, "bucket", a->bucket, sizeof a->bucket) || kvs(l, "secret", a->secret, sizeof a->secret) || kvs(l, "volume", a->volume, sizeof a->volume) ||
            kvs(l, "commit", a->commit, sizeof a->commit) || kvs(l, "msg", a->msg, sizeof a->msg) || kvs(l, "rt", a->rt, sizeof a->rt) || kvs(l, "last", a->last, sizeof a->last) || kvs(l, "upname", a->upname, sizeof a->upname)) continue;
        if (kvn(l, "port", &v)) a->port = v; else if (kvn(l, "iport", &v)) a->iport = v; else if (kvn(l, "cport", &v)) a->cport = v; else if (kvn(l, "mem", &v)) a->mem = v;
        else if (kvn(l, "nat", &v)) a->nat = v; else if (kvn(l, "expose", &v)) a->expose = v; else if (kvn(l, "autodeploy", &v)) a->autodeploy = v; else if (kvn(l, "want", &v)) a->want = v; else if (kvn(l, "deployed", &v)) a->deployed = v;
        else if (kvn(l, "rel", &v)) a->rel = v; else if (kvn(l, "hold", &v)) a->hold = v;
        else if (!strncmp(l, "env=", 4) && strlen(a->env) + strlen(l) < sizeof a->env - 2) { strcat(a->env, l + 4); strcat(a->env, "\n"); }
    }
    fclose(f);
    a->used = a->name[0] && a->owner[0];
}
void db_save(Db *d) {
    char p[PATH_MAX]; dpath(p, sizeof p, "dbs/%s.conf", d->id);
    char b[512]; snprintf(b, sizeof b, "name=%s\nengine=%s\nowner=%s\nuser=%s\npw=%s\ncreated=%lld\n", d->name, d->engine, d->owner, d->user, d->pw, (long long)d->created);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) { if (write(fd, b, strlen(b)) < 0) {} close(fd); }
}
void db_load_all(void) {
    char dir[PATH_MAX], p[PATH_MAX], l[256]; dpath(dir, sizeof dir, "dbs");
    DIR *d = opendir(dir); if (!d) return;
    struct dirent *de; int n = 0;
    while ((de = readdir(d)) && n < MAXDB) {
        char *dot = strstr(de->d_name, ".conf");
        if (!dot || dot[5] || dot == de->d_name) continue;
        Db *x = &dbs[n]; memset(x, 0, sizeof *x);
        snprintf(x->id, sizeof x->id, "%.*s", (int)(dot - de->d_name), de->d_name);
        snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
        FILE *f = fopen(p, "r"); if (!f) continue;
        long long v;
        while (fgets(l, sizeof l, f)) {
            l[strcspn(l, "\r\n")] = 0;
            if (kvs(l, "name", x->name, sizeof x->name) || kvs(l, "engine", x->engine, sizeof x->engine) || kvs(l, "owner", x->owner, sizeof x->owner) || kvs(l, "user", x->user, sizeof x->user) || kvs(l, "pw", x->pw, sizeof x->pw)) continue;
            if (kvn(l, "created", &v)) x->created = v;
        }
        fclose(f);
        x->used = x->owner[0] != 0; n += x->used;
    }
    closedir(d);
}
void dom_save(void) { // chamar travado
    sb b = {0};
    for (int i = 0; i < MAXDOM; i++) if (doms[i].used) sb_f(&b, "%s|%s|%d|%s\n", doms[i].name, doms[i].owner, doms[i].cert, doms[i].token);
    char p[PATH_MAX]; dpath(p, sizeof p, "domains.conf");
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) { if (b.n && write(fd, b.p, b.n) < 0) {} close(fd); }
    free(b.p);
}
void dom_load(void) {
    char p[PATH_MAX], l[400]; dpath(p, sizeof p, "domains.conf");
    FILE *f = fopen(p, "r");
    if (!f) { // primeira execução: cert_domain= (conf) é o domínio do cert.pem do cloudflared, só do administrador
        if (cfg.cert_domain[0] && valid_host(cfg.cert_domain)) {
            snprintf(doms[0].name, sizeof doms[0].name, "%s", cfg.cert_domain); snprintf(doms[0].owner, sizeof doms[0].owner, "%s", cfg.admin);
            doms[0].cert = 1; doms[0].used = 1; dom_save();
        }
        return;
    }
    int n = 0;
    while (fgets(l, sizeof l, f) && n < MAXDOM) {
        l[strcspn(l, "\r\n")] = 0;
        char *a = strchr(l, '|'), *b = a ? strchr(a + 1, '|') : NULL, *c = b ? strchr(b + 1, '|') : NULL;
        if (!c) continue;
        *a = *b = *c = 0;
        snprintf(doms[n].name, sizeof doms[n].name, "%s", l); snprintf(doms[n].owner, sizeof doms[n].owner, "%s", a + 1);
        doms[n].cert = atoi(b + 1); snprintf(doms[n].token, sizeof doms[n].token, "%s", c + 1); doms[n++].used = 1;
    }
    fclose(f);
}
// domínio (cadastrado e acessível a `me`) que termina o host digitado; o mais específico vence
Domain *dom_for(const char *me, const char *host) {
    Domain *best = NULL; size_t hl = strlen(host);
    for (int i = 0; i < MAXDOM; i++) {
        if (!doms[i].used || !can(me, doms[i].owner)) continue;
        size_t dl = strlen(doms[i].name);
        if (hl >= dl && !strcmp(host + hl - dl, doms[i].name) && (hl == dl || host[hl - dl - 1] == '.') && (!best || dl > strlen(best->name))) best = &doms[i];
    }
    return best;
}
void settings_save(void) { char p[PATH_MAX], b[200]; dpath(p, sizeof p, "settings.conf"); snprintf(b, sizeof b, "hook_host=%s\n", hook_host); spit(p, b); }
