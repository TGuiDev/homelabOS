#include "hosting.h"

/* ---------- buckets: pastas de arquivos (imagens, anexos...) com navegador no painel ----------
   Arquivos em data/buckets/<id>/ ; configuração em data/buckets/<id>.conf. Os apps não alcançam data/ (sandbox): o acesso é pelo painel,
   por token de API (Authorization: Bearer) ou, se o bucket for "público", por GET /b/<id>/<caminho> (só rede local; nunca pelo túnel). */
#define BK_MAX (2LL << 30) // por arquivo
#define BK_KEY 300         // caminho dentro do bucket (a query aceita ~2 KB, mesmo com %XX)
Bucket *bk_find(const char *id) {
    for (int i = 0; i < MAXBK; i++) if (bks[i].used && !strcmp(bks[i].id, id)) return &bks[i];
    return NULL;
}
static void bk_save(const Bucket *b) {
    char p[PATH_MAX], t[400]; dpath(p, sizeof p, "buckets/%s.conf", b->id);
    snprintf(t, sizeof t, "name=%s\nowner=%s\ntoken=%s\npublic=%d\ncreated=%lld\n", b->name, b->owner, b->token, b->pub, (long long)b->created);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) { if (write(fd, t, strlen(t)) < 0) {} close(fd); }
}
static __thread long long scan_b, scan_n;
static int scan_cb(const char *p, const struct stat *s, int t, struct FTW *f) { (void)p; (void)f; if (t == FTW_F) { scan_b += s->st_size; scan_n++; } return 0; }
static void bk_rescan(const char *id) { // soma tamanho e nº de arquivos (fora do cadeado) e guarda no bucket
    char p[PATH_MAX]; dpath(p, sizeof p, "buckets/%s", id);
    scan_b = scan_n = 0; nftw(p, scan_cb, 16, FTW_PHYS);
    pthread_mutex_lock(&gmx); Bucket *b = bk_find(id); if (b) { b->bytes = scan_b; b->files = scan_n; } pthread_mutex_unlock(&gmx);
}
void bk_load_all(void) {
    char dir[PATH_MAX], p[PATH_MAX], l[256]; dpath(dir, sizeof dir, "buckets"); mkdirp(dir);
    DIR *d = opendir(dir); if (!d) return;
    struct dirent *de; int n = 0;
    while ((de = readdir(d)) && n < MAXBK) {
        char *dot = strstr(de->d_name, ".conf");
        if (!dot || dot[5] || dot == de->d_name) continue;
        Bucket *x = &bks[n]; memset(x, 0, sizeof *x);
        snprintf(x->id, sizeof x->id, "%.*s", (int)(dot - de->d_name), de->d_name);
        snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
        FILE *f = fopen(p, "r"); if (!f) continue;
        long long v;
        while (fgets(l, sizeof l, f)) {
            l[strcspn(l, "\r\n")] = 0;
            if (kvs(l, "name", x->name, sizeof x->name) || kvs(l, "owner", x->owner, sizeof x->owner) || kvs(l, "token", x->token, sizeof x->token)) continue;
            if (kvn(l, "public", &v)) x->pub = v != 0; else if (kvn(l, "created", &v)) x->created = v;
        }
        fclose(f);
        x->used = x->owner[0] != 0; n += x->used;
        if (x->used && !x->token[0]) { rand_hex(x->token, 16); bk_save(x); } // buckets criados antes do token
    }
    closedir(d);
    for (int i = 0; i < MAXBK; i++) if (bks[i].used) bk_rescan(bks[i].id);
}
// caminho relativo válido: sem "..", sem "." , sem segmento vazio, sem controle ou "\"; barra final já foi tirada
int bk_key_ok(const char *k) {
    if (!*k || strlen(k) > BK_KEY || k[0] == '/') return 0;
    for (const char *s = k;;) {
        size_t l = strcspn(s, "/");
        if (!l || l > 255 || (l == 1 && s[0] == '.') || (l == 2 && s[0] == '.' && s[1] == '.')) return 0;
        for (size_t i = 0; i < l; i++) if ((unsigned char)s[i] < 0x20 || s[i] == 0x7f || s[i] == '\\') return 0;
        s += l; if (!*s) return 1;
        s++;
    }
}
static void bk_norm(char *k) { size_t n = strlen(k); while (n && k[n-1] == '/') k[--n] = 0; }
static void bk_path(char *o, size_t cap, const char *id, const char *key) { if (key[0]) dpath(o, cap, "buckets/%s/%s", id, key); else dpath(o, cap, "buckets/%s", id); }
__thread char scope_bk[40]; // credencial de app (token do bucket): só vale para este bucket
static int bk_get(int c, const char *me, const char *id, Bucket *out) {
    pthread_mutex_lock(&gmx);
    Bucket *b = bk_find(id); int ok = b && can(me, b->owner) && (!scope_bk[0] || !strcmp(scope_bk, id));
    if (ok) *out = *b;
    pthread_mutex_unlock(&gmx);
    if (!ok) jerr(c, 404, "bucket não encontrado");
    return ok;
}
// o caminho (que precisa existir) resolve, depois de seguir links simbólicos, para dentro da pasta do bucket? Barra pasta-link para fora.
static int bk_inside(const char *id, const char *path) {
    char root[PATH_MAX], rr[PATH_MAX], rp[PATH_MAX]; bk_path(root, sizeof root, id, "");
    if (!realpath(root, rr) || !realpath(path, rp)) return 0;
    size_t n = strlen(rr);
    return !strncmp(rp, rr, n) && (rp[n] == '/' || !rp[n]);
}
static int bk_parent_inside(const char *id, const char *path) { char t[PATH_MAX]; snprintf(t, sizeof t, "%s", path); char *q = strrchr(t, '/'); if (!q) return 0; *q = 0; return bk_inside(id, t); }
static void bk_parent(const char *path) { char t[PATH_MAX]; snprintf(t, sizeof t, "%s", path); char *s = strrchr(t, '/'); if (s) { *s = 0; mkdirp(t); } }

static const char *bk_mime(const char *name, int *inl, int *sbx) { // inl: o navegador pode abrir direto; sbx: precisa de CSP sandbox (SVG pode ter script)
    static const struct { const char *e, *m; int inl, sbx; } t[] = {
        {".png", "image/png", 1, 0}, {".jpg", "image/jpeg", 1, 0}, {".jpeg", "image/jpeg", 1, 0}, {".gif", "image/gif", 1, 0}, {".webp", "image/webp", 1, 0},
        {".avif", "image/avif", 1, 0}, {".bmp", "image/bmp", 1, 0}, {".ico", "image/x-icon", 1, 0}, {".svg", "image/svg+xml", 1, 1},
        {".mp4", "video/mp4", 1, 0}, {".m4v", "video/mp4", 1, 0}, {".webm", "video/webm", 1, 0}, {".mov", "video/quicktime", 1, 0},
        {".mp3", "audio/mpeg", 1, 0}, {".wav", "audio/wav", 1, 0}, {".ogg", "audio/ogg", 1, 0}, {".m4a", "audio/mp4", 1, 0}, {".flac", "audio/flac", 1, 0},
        {".pdf", "application/pdf", 1, 0},
        // texto abre como text/plain: HTML, JS e XML enviados nunca executam no navegador
        {".txt", "text/plain; charset=utf-8", 1, 0}, {".md", "text/plain; charset=utf-8", 1, 0}, {".log", "text/plain; charset=utf-8", 1, 0}, {".csv", "text/plain; charset=utf-8", 1, 0},
        {".json", "text/plain; charset=utf-8", 1, 0}, {".yaml", "text/plain; charset=utf-8", 1, 0}, {".yml", "text/plain; charset=utf-8", 1, 0}, {".xml", "text/plain; charset=utf-8", 1, 0},
        {".html", "text/plain; charset=utf-8", 1, 0}, {".htm", "text/plain; charset=utf-8", 1, 0}, {".css", "text/plain; charset=utf-8", 1, 0}, {".js", "text/plain; charset=utf-8", 1, 0}, {NULL, NULL, 0, 0}};
    const char *e = strrchr(name, '.');
    for (int i = 0; e && t[i].e; i++) if (!strcasecmp(e, t[i].e)) { *inl = t[i].inl; *sbx = t[i].sbx; return t[i].m; }
    *inl = *sbx = 0;
    return "application/octet-stream";
}
// envia o arquivo (com Range, para vídeo e áudio andarem); dl=1 força download
static void bk_send(int c, const Req *rq, const char *id, const char *key, int dl) {
    char p[PATH_MAX];
    if (!bk_key_ok(key)) { jerr(c, 404, "não encontrado"); return; }
    bk_path(p, sizeof p, id, key);
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW); struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || !bk_inside(id, p)) { if (fd >= 0) close(fd); jerr(c, 404, "arquivo não encontrado"); return; }
    const char *base = strrchr(key, '/'); base = base ? base + 1 : key;
    int inl, sbx; const char *mt = bk_mime(base, &inl, &sbx);
    long long size = st.st_size, a = 0, e = size - 1; int part = 0;
    if (!strncmp(rq->range, "bytes=", 6) && !strchr(rq->range, ',')) {
        const char *r = rq->range + 6, *dash = strchr(r, '-');
        if (dash) {
            if (*r == '-') { long long n = atoll(r + 1); a = size > n ? size - n : 0; }
            else { a = atoll(r); if (dash[1]) e = atoll(dash + 1); }
            if (e >= size) e = size - 1;
            part = 1;
            if (a > e || a < 0 || size == 0) { close(fd); char h[160]; int l = snprintf(h, sizeof h, "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */%lld\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", size); send_all(c, h, l); return; }
        }
    }
    char nm[300], enc[900], cr[120] = "", h[2200]; size_t k = 0, ek = 0;
    for (const char *q = base; *q && k < sizeof nm - 1; q++) { nm[k++] = isalnum((unsigned char)*q) || strchr("._- ", *q) ? *q : '_'; } // nome de reserva em ASCII
    nm[k] = 0;
    for (const unsigned char *q = (const unsigned char *)base; *q && ek < sizeof enc - 4; q++) { if (isalnum(*q) || strchr("._-", *q)) enc[ek++] = *q; else ek += snprintf(enc + ek, 4, "%%%02X", *q); }
    enc[ek] = 0;
    if (part) snprintf(cr, sizeof cr, "Content-Range: bytes %lld-%lld/%lld\r\n", a, e, size);
    int l = snprintf(h, sizeof h, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %lld\r\nAccept-Ranges: bytes\r\n%sContent-Disposition: %s; filename=\"%s\"; filename*=UTF-8''%s\r\nX-Content-Type-Options: nosniff\r\nCache-Control: private, no-cache\r\nReferrer-Policy: no-referrer\r\n%sConnection: close\r\n\r\n",
                     part ? "206 Partial Content" : "200 OK", mt, e - a + 1, cr, inl && !dl ? "inline" : "attachment", nm, enc, sbx || !inl ? "Content-Security-Policy: sandbox\r\n" : "");
    if (!send_all(c, h, l)) { off_t off = a; long long left = e - a + 1; while (left > 0) { ssize_t r = sendfile(c, fd, &off, left); if (r <= 0) break; left -= r; } }
    close(fd);
}

void api_bk_list(int c, const Req *rq, const char *me) { // GET /api/bucket/list?id=&prefix=
    char id[40], pre[BK_KEY + 8], p[PATH_MAX]; fget(rq->query, "id", id, sizeof id); fget(rq->query, "prefix", pre, sizeof pre); bk_norm(pre);
    Bucket b; if (!bk_get(c, me, id, &b)) return;
    if (pre[0] && !bk_key_ok(pre)) { jerr(c, 400, "pasta inválida"); return; }
    bk_path(p, sizeof p, b.id, pre);
    DIR *d = opendir(p);
    if (!d) { if (pre[0]) { jerr(c, 404, "pasta não encontrada"); return; } mkdirp(p); d = opendir(p); }
    if (d && !bk_inside(b.id, p)) { closedir(d); jerr(c, 404, "pasta não encontrada"); return; }
    sb o = {0}; sb_add(&o, "{\"path\":", 8); sb_str(&o, pre); sb_add(&o, ",\"entries\":[", 12);
    struct dirent *de; int n = 0;
    while (d && (de = readdir(d)) && n < 5000) {
        struct stat st;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") || fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW)) continue;
        int dir = S_ISDIR(st.st_mode); if (!dir && !S_ISREG(st.st_mode)) continue;
        sb_add(&o, n ? ",{\"name\":" : "{\"name\":", n ? 9 : 8); sb_str(&o, de->d_name);
        sb_f(&o, ",\"dir\":%d,\"size\":%lld,\"mtime\":%lld}", dir, dir ? 0LL : (long long)st.st_size, (long long)st.st_mtime); n++;
    }
    if (d) closedir(d);
    sb_add(&o, "]}", 2);
    reply(c, 200, "application/json", o.p, o.n, NULL); free(o.p);
}
void api_bk_file(int c, const Req *rq, const char *me) { // GET /api/bucket/file?id=&key=&dl=1
    char id[40], key[BK_KEY + 8], dl[4]; fget(rq->query, "id", id, sizeof id); fget(rq->query, "key", key, sizeof key); fget(rq->query, "dl", dl, sizeof dl);
    Bucket b; if (!bk_get(c, me, id, &b)) return;
    bk_send(c, rq, b.id, key, dl[0] == '1');
}
void bk_public(int c, const Req *rq) { // GET /b/<id>/<caminho>: só se o bucket for público
    char id[40]; const char *s = rq->path + 3, *sl = strchr(s, '/');
    if (!sl || (size_t)(sl - s) >= sizeof id) { jerr(c, 404, "não encontrado"); return; }
    snprintf(id, sizeof id, "%.*s", (int)(sl - s), s);
    pthread_mutex_lock(&gmx); Bucket *b = bk_find(id); int ok = b && b->pub; pthread_mutex_unlock(&gmx);
    if (!ok) { jerr(c, 404, "não encontrado"); return; }
    char key[BK_KEY + 8]; snprintf(key, sizeof key, "%s", sl + 1); bk_norm(key);
    bk_send(c, rq, id, key, 0);
}
// Authorization: Bearer <token de um bucket> -> usuário dono dele, e scope_bk passa a limitar tudo a esse bucket
const char *bk_scoped(const char *h) {
    if (strncasecmp(h, "Bearer ", 7) || strlen(h + 7) != 32) return NULL;
    char owner[16] = "", id[40] = ""; int found = 0;
    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXBK; i++) if (bks[i].used && bks[i].token[0] && ct_eq(bks[i].token, h + 7)) { snprintf(owner, sizeof owner, "%s", bks[i].owner); snprintf(id, sizeof id, "%s", bks[i].id); found = 1; }
    pthread_mutex_unlock(&gmx);
    if (!found) return NULL;
    const char *who = !strcmp(owner, "shared") ? cfg.admin : owner;
    int adm = is_admin(who);
    pthread_mutex_lock(&acmx); const char *u = intern(who, adm); pthread_mutex_unlock(&acmx);
    if (u) snprintf(scope_bk, sizeof scope_bk, "%s", id);
    return u;
}
void api_bk_create(int c, const Req *rq, const char *me) { // POST name, scope, pub
    char *f = read_body(c, rq, 2048);
    if (!f) { jerr(c, 400, "pedido inválido"); return; }
    char name[64], scope[12], pub[4], id[40]; fget(f, "name", name, sizeof name); fget(f, "scope", scope, sizeof scope); fget(f, "pub", pub, sizeof pub);
    free(f);
    trim(name); clean1(name); slug(name, id, sizeof id, '-');
    if (!id[0]) { jerr(c, 400, "Digite um nome para o bucket."); return; }
    pthread_mutex_lock(&gmx);
    if (bk_find(id)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Já existe um bucket com esse nome."); return; }
    Bucket *b = NULL; for (int i = 0; i < MAXBK && !b; i++) if (!bks[i].used) b = &bks[i];
    if (!b) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Limite de buckets atingido."); return; }
    memset(b, 0, sizeof *b);
    snprintf(b->id, sizeof b->id, "%s", id); snprintf(b->name, sizeof b->name, "%s", name); snprintf(b->owner, sizeof b->owner, "%s", !strcmp(scope, "shared") ? "shared" : me);
    b->pub = !strcmp(pub, "1"); b->created = time(NULL); b->used = 1; rand_hex(b->token, 16);
    char p[PATH_MAX]; bk_path(p, sizeof p, id, ""); mkdirp(p); bk_save(b);
    pthread_mutex_unlock(&gmx);
    au_note("%s [%s]%s%s", name, id, !strcmp(scope, "shared") ? " compartilhado" : "", !strcmp(pub, "1") ? " público" : "");
    jok(c);
}
void api_bk_update(int c, const Req *rq, const char *me) { // POST id, pub
    char *f = read_body(c, rq, 1024);
    if (!f) { jerr(c, 400, "pedido inválido"); return; }
    char id[40], pub[4], rot[4]; fget(f, "id", id, sizeof id); fget(f, "pub", pub, sizeof pub); fget(f, "rotate", rot, sizeof rot);
    free(f);
    Bucket cp; if (!bk_get(c, me, id, &cp)) return;
    pthread_mutex_lock(&gmx);
    Bucket *b = bk_find(id);
    if (b) { if (pub[0]) b->pub = !strcmp(pub, "1"); if (!strcmp(rot, "1")) rand_hex(b->token, 16); bk_save(b); } // rotate=1 invalida o token antigo (apps ligados recebem o novo no próximo início)
    pthread_mutex_unlock(&gmx);
    au_note("[%s]%s%s", id, pub[0] ? (!strcmp(pub, "1") ? " agora público" : " agora privado") : "", !strcmp(rot, "1") ? " token girado" : "");
    jok(c);
}
void api_bk_delete(int c, const Req *rq, const char *me) { // POST id
    char *f = read_body(c, rq, 1024);
    if (!f) { jerr(c, 400, "pedido inválido"); return; }
    char id[40]; fget(f, "id", id, sizeof id);
    free(f);
    Bucket cp; if (!bk_get(c, me, id, &cp)) return;
    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used && !strcmp(apps[i].bucket, id)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Este bucket está ligado a uma aplicação. Desligue-o dela primeiro."); return; }
    Bucket *b = bk_find(id); if (b) b->used = 0;
    pthread_mutex_unlock(&gmx);
    char p[PATH_MAX]; bk_path(p, sizeof p, cp.id, ""); rm_rf(p);
    dpath(p, sizeof p, "buckets/%s.conf", cp.id); unlink(p);
    au_note("%s [%s]", cp.name, cp.id);
    jok(c);
}
void api_bk_upload(int c, const Req *rq, const char *me) { // POST /api/bucket/upload?id=&key=  corpo = o arquivo
    char id[40], key[BK_KEY + 8], p[PATH_MAX], tmp[PATH_MAX + 40], r8[9]; fget(rq->query, "id", id, sizeof id); fget(rq->query, "key", key, sizeof key); bk_norm(key);
    Bucket b; if (!bk_get(c, me, id, &b)) return;
    if (!bk_key_ok(key)) { jerr(c, 400, "Nome de arquivo inválido (use até 300 caracteres, sem \"..\" nem \\)."); return; }
    if (rq->clen < 0 || rq->clen > BK_MAX) { jerr(c, 413, "Arquivo maior que 2 GB."); return; }
    struct statvfs sv; char dd[PATH_MAX]; dpath(dd, sizeof dd, "buckets");
    if (!statvfs(dd, &sv) && (unsigned long long)sv.f_bavail * sv.f_frsize < (unsigned long long)rq->clen + (512ULL << 20)) { jerr(c, 413, "Sem espaço no servidor para este arquivo."); return; }
    bk_path(p, sizeof p, b.id, key); bk_parent(p);
    if (!bk_parent_inside(b.id, p)) { jerr(c, 400, "Caminho inválido."); return; }
    rand_hex(r8, 4); dpath(tmp, sizeof tmp, "buckets/%s.up-%s", b.id, r8); // temporário fora da pasta do bucket: nunca aparece na lista
    if (body_to_file(c, rq, tmp)) { jerr(c, 500, "envio interrompido (disco cheio ou conexão perdida)"); return; }
    if (rename(tmp, p)) { unlink(tmp); jerr(c, 409, "Não deu para guardar: já existe uma pasta (ou um arquivo no caminho) com esse nome."); return; }
    bk_rescan(b.id);
    au_note("[%s] %s (%lld bytes)", b.id, key, rq->clen);
    jok(c);
}
void api_bk_ops(int c, const Req *rq, const char *me, const char *op) { // POST id, key[, to]: rm | mv | mkdir
    char *f = read_body(c, rq, 4096);
    if (!f) { jerr(c, 400, "pedido inválido"); return; }
    char id[40], key[BK_KEY + 8], to[BK_KEY + 8], p[PATH_MAX], p2[PATH_MAX];
    fget(f, "id", id, sizeof id); fget(f, "key", key, sizeof key); fget(f, "to", to, sizeof to);
    free(f); bk_norm(key); bk_norm(to);
    Bucket b; if (!bk_get(c, me, id, &b)) return;
    if (!bk_key_ok(key)) { jerr(c, 400, "Nome inválido."); return; }
    bk_path(p, sizeof p, b.id, key);
    struct stat st; int have = !lstat(p, &st);
    if (!strcmp(op, "mkdir")) {
        if (have) { jerr(c, 409, "Já existe algo com esse nome."); return; }
        bk_parent(p);
        if (!bk_parent_inside(b.id, p)) { jerr(c, 400, "Caminho inválido."); return; }
        if (mkdir(p, 0755)) { jerr(c, 409, "Não deu para criar a pasta (há um arquivo com esse nome no caminho?)."); return; }
    } else if (!strcmp(op, "rm")) {
        if (!have || !bk_parent_inside(b.id, p)) { jerr(c, 404, "não encontrado"); return; }
        if (S_ISDIR(st.st_mode)) rm_rf(p); else unlink(p);
        bk_rescan(b.id);
    } else { // mv
        if (!have) { jerr(c, 404, "não encontrado"); return; }
        if (!bk_key_ok(to)) { jerr(c, 400, "Novo nome inválido."); return; }
        bk_path(p2, sizeof p2, b.id, to); bk_parent(p2);
        if (!bk_parent_inside(b.id, p) || !bk_parent_inside(b.id, p2)) { jerr(c, 400, "Caminho inválido."); return; }
        if (renameat2(AT_FDCWD, p, AT_FDCWD, p2, RENAME_NOREPLACE)) { jerr(c, errno == EEXIST ? 409 : 400, errno == EEXIST ? "Já existe algo com esse nome." : "Não deu para mover para lá."); return; }
    }
    if (!strcmp(op, "mv")) au_note("[%s] %s -> %s", b.id, key, to); else au_note("[%s] %s", b.id, key);
    jok(c);
}
