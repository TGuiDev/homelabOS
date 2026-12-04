#include "hosting.h"

/* ---------- estatísticas + proxy contador ----------
   Cada app tem um proxy na porta pública (a do túnel e da rede). O app de verdade escuta em 127.0.0.1:<iport>.
   O proxy lê o cabeçalho, repassa com "Connection: close" (uma requisição por conexão: contagem exata; Upgrade/WebSocket vira túnel)
   e registra. Guarda por hora (stats.tsv) e por dia os "tops" (top-<dia>.tsv), dentro de apps/<id>/. IP nunca é gravado: só um hash
   com sal que muda todo dia, então "visitante" é único por dia e não dá para seguir alguém entre dias. */
#define HB 10
#define TOPN 80
#define NKIND 5 // 0 páginas, 1 origens, 2 países, 3 navegadores, 4 dispositivos
#define HSET 4096
#define DSET 16384
#define KEEP_DAYS 35
static const int LATMS[HB] = {10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000};
enum { H_HOUR, H_REQ, H_PAGES, H_BOTS, H_S2, H_S3, H_S4, H_S5, H_BIN, H_BOUT, H_LATSUM, H_UNIQ, H_DUNIQ, H_LAT, H_N = H_LAT + HB };
typedef long long Row[H_N];
typedef struct { char k[96]; int n; } Top;
typedef struct {
    char id[32]; int used;
    Row cur; long long day, dcount;
    uint64_t *hset, *dset;
    struct { uint64_t h; time_t t; } seen[256];
    Top top[NKIND][TOPN];
} Stat;
static Stat sts[MAXAPP];
static pthread_mutex_t smx = PTHREAD_MUTEX_INITIALIZER; // ordem: gmx antes de smx, nunca o contrário
static char salt[33];

static long long hour_of(time_t t) { return (long long)t - (long long)t % 3600; }
static long long day_start(time_t t) { struct tm m; localtime_r(&t, &m); return (long long)t - m.tm_hour * 3600 - m.tm_min * 60 - m.tm_sec; }
static void row_write(FILE *f, const Row r) { for (int i = 0; i < H_N; i++) fprintf(f, i ? "\t%lld" : "%lld", r[i]); fputc('\n', f); }
static int row_parse(const char *l, Row r) {
    for (int i = 0; i < H_N; i++) { char *e; r[i] = strtoll(l, &e, 10); if (e == l) return 0; l = *e == '\t' ? e + 1 : e; }
    return 1;
}
static void st_path(char *o, size_t c, const char *id, const char *f) { dpath(o, c, "apps/%s/%s", id, f); }
static void st_append(const char *id, const Row r) { // só se a pasta do app existir (app apagado não ressuscita)
    char p[PATH_MAX]; st_path(p, sizeof p, id, "stats.tsv");
    FILE *f = fopen(p, "a");
    if (f) { row_write(f, r); fclose(f); }
}
static void top_file(char *o, size_t c, const char *id, long long day) { char f[48]; snprintf(f, sizeof f, "top-%lld.tsv", day); st_path(o, c, id, f); }
static void top_add_n(Top *t, int cap, const char *key, int n) { // cheio: soma em "(outros)" na última posição
    int i = 0;
    for (; i < cap - 1 && t[i].k[0]; i++) if (!strcmp(t[i].k, key)) { t[i].n += n; return; }
    if (i < cap - 1) { snprintf(t[i].k, sizeof t[i].k, "%s", key); t[i].n = n; return; }
    snprintf(t[cap - 1].k, sizeof t[cap - 1].k, "(outros)"); t[cap - 1].n += n;
}
static void top_save(Stat *s) {
    char p[PATH_MAX]; top_file(p, sizeof p, s->id, s->day);
    FILE *f = fopen(p, "w");
    if (!f) return;
    for (int k = 0; k < NKIND; k++) for (int i = 0; i < TOPN && s->top[k][i].k[0]; i++) fprintf(f, "%d\t%d\t%s\n", k, s->top[k][i].n, s->top[k][i].k);
    fclose(f);
}
// lê um arquivo de tops e soma em dst[NKIND] (cada um com cap posições)
static void top_load(const char *p, Top (*dst)[TOPN], int cap) {
    FILE *f = fopen(p, "r"); char l[200];
    while (f && fgets(l, sizeof l, f)) {
        l[strcspn(l, "\r\n")] = 0;
        int k, n, o;
        if (sscanf(l, "%d\t%d\t%n", &k, &n, &o) >= 2 && k >= 0 && k < NKIND) top_add_n(dst[k], cap, l + o, n);
    }
    if (f) fclose(f);
}
static void st_load(Stat *s, time_t now) { // restaura o que um reinício interrompeu
    char p[PATH_MAX], l[512]; Row r;
    st_path(p, sizeof p, s->id, "stats.cur");
    FILE *f = fopen(p, "r");
    if (f && fgets(l, sizeof l, f) && row_parse(l, r)) {
        if (r[H_HOUR] == hour_of(now)) memcpy(s->cur, r, sizeof r);
        else if (r[H_REQ]) st_append(s->id, r);
        if (day_start(r[H_HOUR]) == day_start(now)) s->dcount = r[H_DUNIQ];
    }
    if (f) fclose(f);
    s->day = day_start(now);
    s->cur[H_HOUR] = hour_of(now); s->cur[H_DUNIQ] = s->dcount;
    top_file(p, sizeof p, s->id, s->day);
    top_load(p, s->top, TOPN);
}
static Stat *st_get(const char *id, time_t now) { // travado em smx
    Stat *fr = NULL;
    for (int i = 0; i < MAXAPP; i++) {
        if (sts[i].used) { if (!strcmp(sts[i].id, id)) return &sts[i]; }
        else if (!fr) fr = &sts[i];
    }
    if (!fr) return NULL;
    memset(fr, 0, sizeof *fr);
    fr->used = 1; snprintf(fr->id, sizeof fr->id, "%s", id);
    fr->hset = calloc(HSET, sizeof(uint64_t)); fr->dset = calloc(DSET, sizeof(uint64_t));
    st_load(fr, now);
    return fr;
}
static void st_roll(Stat *s, time_t now) { // virou a hora (e talvez o dia)
    if (s->cur[H_HOUR] == hour_of(now)) return;
    if (s->cur[H_REQ]) st_append(s->id, s->cur);
    long long nd = day_start(now);
    if (nd != s->day) {
        top_save(s);
        memset(s->top, 0, sizeof s->top); memset(s->dset, 0, DSET * sizeof(uint64_t));
        s->dcount = 0; s->day = nd;
        char d[PATH_MAX]; DIR *dr; dpath(d, sizeof d, "apps/%s", s->id);
        if ((dr = opendir(d))) { // apaga tops antigos
            for (struct dirent *de; (de = readdir(dr));) {
                long long dd;
                if (sscanf(de->d_name, "top-%lld.tsv", &dd) == 1 && dd < nd - (long long)KEEP_DAYS * 86400) { char f[PATH_MAX * 2]; snprintf(f, sizeof f, "%s/%s", d, de->d_name); unlink(f); }
            }
            closedir(dr);
        }
    }
    memset(s->cur, 0, sizeof s->cur); s->cur[H_HOUR] = hour_of(now); s->cur[H_DUNIQ] = s->dcount;
    memset(s->hset, 0, HSET * sizeof(uint64_t));
}
static void st_flush(Stat *s) {
    char p[PATH_MAX], t[PATH_MAX + 8]; st_path(p, sizeof p, s->id, "stats.cur");
    snprintf(t, sizeof t, "%s.tmp", p);
    FILE *f = fopen(t, "w"); // sem mkdir: se o app foi apagado, simplesmente não grava
    if (!f) return;
    s->cur[H_DUNIQ] = s->dcount;
    row_write(f, s->cur); fclose(f); rename(t, p);
    top_save(s);
}
static int set_add(uint64_t *set, size_t cap, uint64_t h) { // 1 se era novo; conjunto saturado => 0 (conta a menos, não quebra)
    size_t i = h % cap;
    for (int n = 0; n < 64; n++, i = (i + 1) % cap) { if (!set[i]) { set[i] = h; return 1; } if (set[i] == h) return 0; }
    return 0;
}
int stats_brief(const char *id, int *online, long long *vis) { // visitantes online (5 min) e únicos de hoje
    time_t now = time(NULL); *online = 0; *vis = 0;
    pthread_mutex_lock(&smx);
    for (int i = 0; i < MAXAPP; i++) if (sts[i].used && !strcmp(sts[i].id, id)) {
        for (int k = 0; k < 256; k++) if (sts[i].seen[k].h && now - sts[i].seen[k].t < 300) (*online)++;
        *vis = sts[i].day == day_start(now) ? sts[i].dcount : 0;
    }
    pthread_mutex_unlock(&smx);
    return 0;
}

static int has_ci(const char *h, const char *n) { return strcasestr(h, n) != NULL; }
static int is_bot(const char *ua) {
    static const char *w[] = {"bot", "crawl", "spider", "slurp", "curl/", "wget", "python-", "go-http", "headless", "monitor", "uptime", "pingdom", "lighthouse", "preview", "scanner", "httpclient", "java/", "libwww", "axios", "node-fetch", "aiohttp", "okhttp", "cfnetwork", NULL};
    if (!ua[0]) return 1;
    for (int i = 0; w[i]; i++) if (has_ci(ua, w[i])) return 1;
    return 0;
}
static const char *ua_browser(const char *ua) {
    if (has_ci(ua, "edg/") || has_ci(ua, "edge/")) return "Edge";
    if (has_ci(ua, "opr/") || has_ci(ua, "opera")) return "Opera";
    if (has_ci(ua, "firefox") || has_ci(ua, "fxios")) return "Firefox";
    if (has_ci(ua, "chrome") || has_ci(ua, "crios")) return "Chrome";
    if (has_ci(ua, "safari")) return "Safari";
    return "Outro";
}
static const char *ua_device(const char *ua) {
    if (has_ci(ua, "ipad") || has_ci(ua, "tablet")) return "Tablet";
    if (has_ci(ua, "mobi") || has_ci(ua, "android") || has_ci(ua, "iphone")) return "Celular";
    return "Computador";
}
// caminho sem query; números e hashes longos viram :id para os "tops" não explodirem
static void norm_path(char *o, size_t cap, const char *in) {
    size_t j = 0;
    for (const char *p = in; *p && *p != '?' && *p != '#' && j + 8 < cap;) {
        if (*p == '/') { o[j++] = *p++; continue; }
        size_t n = strcspn(p, "/?#"), dig = 0, hex = 0;
        for (size_t k = 0; k < n; k++) { dig += isdigit((unsigned char)p[k]) != 0; hex += isxdigit((unsigned char)p[k]) != 0 || p[k] == '-'; }
        if ((n >= 3 && dig == n) || (n >= 16 && hex == n)) { memcpy(o + j, ":id", 3); j += 3; }
        else { size_t m = n < cap - j - 8 ? n : cap - j - 8; memcpy(o + j, p, m); j += m; }
        p += n;
    }
    o[j] = 0;
    if (!j) { o[0] = '/'; o[1] = 0; }
}
void stats_record(const char *id, const Hit *h) {
    time_t now = time(NULL);
    int bot = is_bot(h->ua), ok = h->status > 0 && h->status < 400;
    const char *last = strrchr(h->path, '/'); last = last ? last + 1 : h->path;
    int page = !bot && ok && !strcmp(h->method, "GET") && (!strchr(last, '.') || has_ci(last, ".html") || has_ci(last, ".htm"));
    uint64_t hv = 0;
    if (!bot && ok) {
        char in[300], d[32]; uint8_t out[32];
        snprintf(d, sizeof d, "%lld", day_start(now));
        int n = snprintf(in, sizeof in, "%s|%s|%s|%s", salt, d, id, h->ip);
        sha256((uint8_t *)in, n, out); memcpy(&hv, out, 8); if (!hv) hv = 1;
    }
    char path[120] = "", ref[120] = "", ctry[16] = "", brw[16] = "", dev[16] = "";
    if (page) {
        norm_path(path + 0, sizeof path, h->path);
        const char *u = strstr(h->ref, "://"); u = u ? u + 3 : h->ref;
        size_t hl = strcspn(u, "/:"), mine = strcspn(h->host, ":");
        if (!h->ref[0]) snprintf(ref, sizeof ref, "(direto)");
        else if (!(hl == mine && !strncasecmp(u, h->host, hl))) snprintf(ref, sizeof ref, "%.*s", (int)(hl < 100 ? hl : 100), u); // navegação interna não conta
        if (h->country[0]) snprintf(ctry, sizeof ctry, "%s", h->country); else snprintf(ctry, sizeof ctry, "(rede local)");
        snprintf(brw, sizeof brw, "%s", ua_browser(h->ua)); snprintf(dev, sizeof dev, "%s", ua_device(h->ua));
    }
    pthread_mutex_lock(&smx);
    Stat *s = st_get(id, now);
    if (!s) { pthread_mutex_unlock(&smx); return; }
    st_roll(s, now);
    long long *c = s->cur;
    c[H_REQ]++; c[H_BIN] += h->bin; c[H_BOUT] += h->bout; c[H_LATSUM] += h->ms;
    if (bot) c[H_BOTS]++;
    int cl = h->status / 100;
    c[cl == 3 ? H_S3 : cl == 4 ? H_S4 : cl == 5 || cl == 0 ? H_S5 : H_S2]++;
    int b = 0; while (b < HB - 1 && h->ms > LATMS[b]) b++;
    c[H_LAT + b]++;
    if (hv) {
        if (set_add(s->hset, HSET, hv)) c[H_UNIQ]++;
        if (set_add(s->dset, DSET, hv)) { s->dcount++; c[H_DUNIQ] = s->dcount; }
        int slot = 0;
        for (int i = 0; i < 256; i++) { if (s->seen[i].h == hv) { slot = i; break; } if (s->seen[i].t < s->seen[slot].t) slot = i; }
        s->seen[slot].h = hv; s->seen[slot].t = now;
    }
    if (page) {
        c[H_PAGES]++;
        top_add_n(s->top[0], TOPN, path, 1);
        if (ref[0]) top_add_n(s->top[1], TOPN, ref, 1);
        top_add_n(s->top[2], TOPN, ctry, 1); top_add_n(s->top[3], TOPN, brw, 1); top_add_n(s->top[4], TOPN, dev, 1);
    }
    pthread_mutex_unlock(&smx);
}

void stats_flush_all(void) {
    char live[MAXAPP][32]; int nl = 0;
    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used) snprintf(live[nl++], 32, "%s", apps[i].id);
    pthread_mutex_unlock(&gmx);
    time_t now = time(NULL);
    pthread_mutex_lock(&smx);
    for (int i = 0; i < MAXAPP; i++) if (sts[i].used) {
        int alive = 0;
        for (int k = 0; k < nl; k++) if (!strcmp(live[k], sts[i].id)) alive = 1;
        if (!alive) { free(sts[i].hset); free(sts[i].dset); memset(&sts[i], 0, sizeof sts[i]); continue; }
        st_roll(&sts[i], now); st_flush(&sts[i]);
    }
    pthread_mutex_unlock(&smx);
}
void *stats_thread(void *arg) {
    (void)arg;
    char p[PATH_MAX]; dpath(p, sizeof p, "stats.salt");
    if (slurp(p, salt, sizeof salt) || strlen(salt) < 32) {
        rand_hex(salt, 16);
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { if (write(fd, salt, 32) < 0) {} close(fd); }
    }
    time_t now = time(NULL);
    pthread_mutex_lock(&gmx); // carrega o que ficou do último run
    char ids[MAXAPP][32]; int n = 0;
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used) snprintf(ids[n++], 32, "%s", apps[i].id);
    pthread_mutex_unlock(&gmx);
    pthread_mutex_lock(&smx); for (int i = 0; i < n; i++) st_get(ids[i], now); pthread_mutex_unlock(&smx);
    while (!quit) { for (int i = 0; i < 30 && !quit; i++) sleep(1); stats_flush_all(); }
    return NULL;
}

// GET /api/stats?app=<id|all>&range=24h|7d|30d
static int cmp_top(const void *a, const void *b) { return ((const Top *)b)->n - ((const Top *)a)->n; }
void api_stats(int c, const Req *rq, const char *me) {
    char app[40], range[8];
    fget(rq->query, "app", app, sizeof app); fget(rq->query, "range", range, sizeof range);
    int nd = !strcmp(range, "30d") ? 30 : !strcmp(range, "7d") ? 7 : 1, nh = nd == 1 ? 24 : nd * 24;
    struct { char id[32], name[64]; } tg[MAXAPP]; int nt = 0, all = !app[0] || !strcmp(app, "all");
    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used && can(me, apps[i].owner) && (all || !strcmp(apps[i].id, app))) {
        snprintf(tg[nt].id, 32, "%s", apps[i].id); snprintf(tg[nt].name, 64, "%s", apps[i].name); nt++;
    }
    pthread_mutex_unlock(&gmx);
    if (!nt && !all) { jerr(c, 404, "aplicação não encontrada"); return; }
    time_t now = time(NULL);
    long long w0 = hour_of(now) - (long long)(nh - 1) * 3600, d0 = day_start(now) - (long long)(nd - 1) * 86400;
    long long tot[H_N] = {0}, *hreq = calloc(nh, 8), *hvis = calloc(nh, 8), dv[31] = {0}, online = 0;
    Top (*agg)[256] = calloc(NKIND, sizeof *agg), (*day)[TOPN] = calloc(NKIND, sizeof *day);
    Row *rows = malloc(2400 * sizeof(Row));
    for (int a = 0; a < nt; a++) {
        long long dmax[31] = {0}; int aon = 0;
        int nr = 0;
        char p[PATH_MAX]; st_path(p, sizeof p, tg[a].id, "stats.tsv");
        FILE *f = fopen(p, "r"); char l[512];
        while (f && nr < 2399 && fgets(l, sizeof l, f)) if (row_parse(l, rows[nr])) nr++;
        if (f) fclose(f);
        pthread_mutex_lock(&smx);
        Stat *s = st_get(tg[a].id, now);
        if (s) {
            if (s->cur[H_HOUR]) memcpy(rows[nr++], s->cur, sizeof(Row));
            for (int k = 0; k < 256; k++) if (s->seen[k].h && now - s->seen[k].t < 300) aon++;
            for (int k = 0; k < NKIND; k++) for (int i = 0; i < TOPN && s->top[k][i].k[0]; i++) top_add_n(day[k], TOPN, s->top[k][i].k, s->top[k][i].n);
        }
        long long today = s ? s->day : 0;
        pthread_mutex_unlock(&smx);
        for (int r = 0; r < nr; r++) {
            long long hr = rows[r][H_HOUR];
            if (hr >= w0) {
                int ix = (int)((hr - w0) / 3600); if (ix >= nh) ix = nh - 1;
                for (int i = 1; i < H_N; i++) if (i != H_UNIQ && i != H_DUNIQ) tot[i] += rows[r][i];
                hreq[ix] += rows[r][H_REQ]; hvis[ix] += rows[r][H_UNIQ];
            }
            long long ds = day_start(hr);
            if (ds >= d0 - 3600) { int di = (int)((ds - d0 + 43200) / 86400); if (di >= 0 && di < nd && rows[r][H_DUNIQ] > dmax[di]) dmax[di] = rows[r][H_DUNIQ]; }
        }
        for (int d = 0; d < nd; d++) dv[d] += dmax[d];
        for (int d = 1; d < nd; d++) { // dias anteriores vêm dos arquivos; o de hoje já veio da memória
            char tf[PATH_MAX]; long long ds = day_start(day_start(now) + 12 * 3600 - (long long)d * 86400);
            if (ds == today) continue;
            top_file(tf, sizeof tf, tg[a].id, ds); top_load(tf, day, TOPN);
        }
        for (int k = 0; k < NKIND; k++) for (int i = 0; i < TOPN && day[k][i].k[0]; i++) top_add_n(agg[k], 256, day[k][i].k, day[k][i].n);
        memset(day, 0, NKIND * sizeof *day);
        online += aon;
    }
    free(rows);
    long long vis = 0; for (int d = 0; d < nd; d++) vis += dv[d];
    long long n50 = 0, n95 = 0, ln = 0; for (int i = 0; i < HB; i++) ln += tot[H_LAT + i];
    for (int i = 0, acc = 0; i < HB; i++) { acc += tot[H_LAT + i]; if (!n50 && acc * 2 >= ln && ln) n50 = LATMS[i]; if (!n95 && acc * 100 >= ln * 95 && ln) n95 = LATMS[i]; }
    sb b = {0};
    sb_f(&b, "{\"range\":\"%s\",\"now\":%lld,\"online\":%lld,\"visitors_today\":%lld,\"visitors\":%lld,\"req\":%lld,\"pages\":%lld,\"bots\":%lld,\"s2\":%lld,\"s3\":%lld,\"s4\":%lld,\"s5\":%lld,\"bin\":%lld,\"bout\":%lld,\"p50\":%lld,\"p95\":%lld,\"avg\":%lld",
         nd == 30 ? "30d" : nd == 7 ? "7d" : "24h", (long long)now, online, dv[nd - 1], vis, tot[H_REQ], tot[H_PAGES], tot[H_BOTS], tot[H_S2], tot[H_S3], tot[H_S4], tot[H_S5], tot[H_BIN], tot[H_BOUT], n50, n95, tot[H_REQ] ? tot[H_LATSUM] / tot[H_REQ] : 0);
    sb_f(&b, ",\"hours\":[");
    for (int i = 0; i < nh; i++) sb_f(&b, "%s[%lld,%lld,%lld]", i ? "," : "", w0 + (long long)i * 3600, hreq[i], hvis[i]);
    sb_f(&b, "],\"days\":[");
    for (int d = 0; d < nd; d++) sb_f(&b, "%s[%lld,%lld]", d ? "," : "", d0 + (long long)d * 86400, dv[d]);
    sb_f(&b, "],\"top\":{");
    static const char *KN[NKIND] = {"pages", "refs", "countries", "browsers", "devices"};
    for (int k = 0; k < NKIND; k++) {
        int n = 0; while (n < 256 && agg[k][n].k[0]) n++;
        qsort(agg[k], n, sizeof(Top), cmp_top);
        sb_f(&b, "%s\"%s\":[", k ? "," : "", KN[k]);
        for (int i = 0; i < n && i < 10; i++) { sb_f(&b, "%s[", i ? "," : ""); sb_str(&b, agg[k][i].k); sb_f(&b, ",%d]", agg[k][i].n); }
        sb_add(&b, "]", 1);
    }
    sb_add(&b, "}", 1);
    if (all) { // por aplicação (o nome sai à parte para escapar direito)
        sb_f(&b, ",\"apps\":[");
        for (int a = 0; a < nt; a++) { int on; long long v; stats_brief(tg[a].id, &on, &v); sb_f(&b, "%s{\"id\":", a ? "," : ""); sb_str(&b, tg[a].id); sb_add(&b, ",\"name\":", 8); sb_str(&b, tg[a].name); sb_f(&b, ",\"online\":%d,\"vis\":%lld}", on, v); }
        sb_add(&b, "]", 1);
    }
    sb_add(&b, "}", 1);
    reply(c, 200, "application/json", b.p, b.n, NULL);
    free(b.p); free(hreq); free(hvis); free(agg); free(day);
}
