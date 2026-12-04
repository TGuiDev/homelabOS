#include "hosting.h"

/* ---------- cloudflare tunnel ---------- */
static void cf_creds(char *o, size_t c, const char *id) { const char *h = getenv("HOME"); snprintf(o, c, "%s/.cloudflared/%s.json", h ? h : "/root", id); }
// garante que o túnel "hosting" existe e guarda o id; err recebe o motivo em caso de falha
static pthread_mutex_t tmx = PTHREAD_MUTEX_INITIALIZER;
static int tunnel_ensure_(char *err, size_t ec);
static int tunnel_ensure(char *err, size_t ec) { pthread_mutex_lock(&tmx); int r = tunnel_ensure_(err, ec); pthread_mutex_unlock(&tmx); return r; }
static int tunnel_ensure_(char *err, size_t ec) {
    if (tunnel_id[0]) return 0;
    if (!tools.cloudflared) { snprintf(err, ec, "cloudflared não está instalado"); return -1; }
    char p[PATH_MAX]; dpath(p, sizeof p, "tunnel.id");
    slurp(p, tunnel_id, sizeof tunnel_id); trim(tunnel_id);
    if (tunnel_id[0]) return 0;
    for (int tr = 0; tr < 2; tr++) {
        sb o = {0};
        char *av[] = {"cloudflared", "tunnel", "list", "--name", cfg.tunnel, "--output", "json", NULL};
        int rc = capture(av, &o, NULL, 30);
        if (rc == 0 && o.p && jfind(o.p, "id", tunnel_id, sizeof tunnel_id)) { spit(p, tunnel_id); free(o.p); return 0; }
        free(o.p);
        if (tr) break;
        sb c = {0};
        char *cr[] = {"cloudflared", "tunnel", "create", cfg.tunnel, NULL};
        rc = capture(cr, &c, NULL, 60);
        if (rc) { snprintf(err, ec, "não consegui criar o túnel: %.120s", c.p ? c.p : "sem resposta"); free(c.p); return -1; }
        free(c.p);
    }
    tunnel_id[0] = 0; snprintf(err, ec, "túnel %s não encontrado", cfg.tunnel);
    return -1;
}
// chamada à API do Cloudflare via curl; a configuração (com o token) vai pelo stdin, não aparece em ps
int cf_api(const Domain *d, const char *method, const char *path, const char *body, sb *out) {
    sb cfgb = {0};
    char u[400], hv[200]; snprintf(u, sizeof u, "%s%s", cfg.cf_api, path); snprintf(hv, sizeof hv, "Authorization: Bearer %s", d->token);
    SBS(&cfgb, "silent\nshow-error\nmax-time = 25\nurl = "); cfq(&cfgb, u);
    SBS(&cfgb, "\nrequest = "); cfq(&cfgb, method);
    SBS(&cfgb, "\nheader = "); cfq(&cfgb, hv);
    SBS(&cfgb, "\nheader = \"Content-Type: application/json\"\n");
    if (body) { SBS(&cfgb, "data = "); cfq(&cfgb, body); SBS(&cfgb, "\n"); }
    char *av[] = {"curl", "-K", "-", NULL};
    int rc = capture(av, out, cfgb.p, 30);
    free(cfgb.p);
    return rc;
}
void cf_err(const sb *o, char *err, size_t ec) {
    char m[160];
    if (o->p && jfind(o->p, "message", m, sizeof m)) snprintf(err, ec, "Cloudflare: %s", m);
    else snprintf(err, ec, "Cloudflare não respondeu");
}
// cria (ou atualiza) o CNAME host -> túnel
int dns_route(const Domain *d, const char *host, char *err, size_t ec) {
    if (tunnel_ensure(err, ec)) return -1;
    if (d->cert) { // domínio do cert.pem: o próprio cloudflared cria o registro
        sb o = {0};
        char *av[] = {"cloudflared", "tunnel", "route", "dns", "--overwrite-dns", tunnel_id, (char *)host, NULL};
        int rc = capture(av, &o, NULL, 60);
        if (rc) snprintf(err, ec, "DNS: %.140s", o.p ? o.p : "falhou");
        free(o.p);
        return rc ? -1 : 0;
    }
    sb o = {0}; char zid[40], pth[200], rid[40], body[400];
    snprintf(pth, sizeof pth, "/zones?name=%s", d->name);
    cf_api(d, "GET", pth, NULL, &o);
    const char *r = o.p ? jarr(o.p, "result") : NULL;
    if (!r || !jfind(r, "id", zid, sizeof zid)) { cf_err(&o, err, ec); free(o.p); return -1; }
    free(o.p); o = (sb){0};
    snprintf(pth, sizeof pth, "/zones/%s/dns_records?type=CNAME&name=%s", zid, host);
    cf_api(d, "GET", pth, NULL, &o);
    r = o.p ? jarr(o.p, "result") : NULL;
    int exists = r && jfind(r, "id", rid, sizeof rid);
    if (exists) { // nunca sobrescreve um registro que não aponta para o nosso túnel (evita tomar um subdomínio que já tem outro dono/destino)
        char ct[160], want[100]; snprintf(want, sizeof want, "%s.cfargotunnel.com", tunnel_id);
        if (!jfind(r, "content", ct, sizeof ct) || strcmp(ct, want)) { free(o.p); snprintf(err, ec, "Esse endereço já existe no Cloudflare e aponta para outro lugar. Remova o registro lá antes de usá-lo aqui."); return -1; }
    }
    free(o.p); o = (sb){0};
    snprintf(body, sizeof body, "{\"type\":\"CNAME\",\"name\":\"%s\",\"content\":\"%s.cfargotunnel.com\",\"proxied\":true,\"ttl\":1}", host, tunnel_id);
    if (exists) snprintf(pth, sizeof pth, "/zones/%s/dns_records/%s", zid, rid); else snprintf(pth, sizeof pth, "/zones/%s/dns_records", zid);
    cf_api(d, exists ? "PUT" : "POST", pth, body, &o);
    int ok = o.p && jtrue(o.p, "success");
    if (!ok) cf_err(&o, err, ec);
    free(o.p);
    return ok ? 0 : -1;
}
void tunnel_write_cfg(void) { // chamar travado
    char p[PATH_MAX], cr[PATH_MAX]; dpath(p, sizeof p, "tunnel.yml"); cf_creds(cr, sizeof cr, tunnel_id);
    sb b = {0};
    sb_f(&b, "tunnel: %s\ncredentials-file: %s\ningress:\n", tunnel_id, cr);
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used && apps[i].host[0] && valid_host(apps[i].host)) sb_f(&b, "  - hostname: %s\n    service: http://127.0.0.1:%d\n", apps[i].host, apps[i].port);
    if (hook_host[0] && valid_host(hook_host)) sb_f(&b, "  - hostname: %s\n    service: http://127.0.0.1:%d\n", hook_host, cfg.port);
    sb_add(&b, "  - service: http_status:404\n", 30);
    spit(p, b.p); free(b.p);
}
