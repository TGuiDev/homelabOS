#include "hosting.h"

// GET /api/audit?n=200: mais recentes primeiro. O administrador vê tudo; os outros só as próprias ações.
static void audit_reply(int c, const Req *rq, const char *me) {
    char nb[16]; fget(rq->query, "n", nb, sizeof nb);
    int want = atoi(nb), adm = is_admin(me);
    if (want <= 0 || want > 2000) want = 200;
    char p[PATH_MAX], p1[PATH_MAX + 4]; dpath(p, sizeof p, "audit.log"); snprintf(p1, sizeof p1, "%s.1", p);
    const char *files[2] = {p, p1};
    size_t ml = strlen(me);
    sb b = {0}; int got = 0;
    sb_add(&b, "{\"admin\":", 9); sb_add(&b, adm ? "1" : "0", 1); sb_add(&b, ",\"entries\":[", 12);
    pthread_mutex_lock(&aumx);
    for (int f = 0; f < 2 && got < want; f++) {
        int fd = open(files[f], O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        struct stat st; char *all = NULL; ssize_t len = 0;
        if (!fstat(fd, &st) && st.st_size > 0 && st.st_size <= 4 * AUDIT_MAX && (all = malloc(st.st_size + 1))) { len = read(fd, all, st.st_size); if (len < 0) len = 0; all[len] = 0; }
        close(fd);
        if (!all) continue;
        char *end = all + len;
        while (end > all && got < want) {
            if (end[-1] == '\n') *--end = 0;
            char *ls = end; while (ls > all && ls[-1] != '\n') ls--;
            char *fld[5] = {0}; int nf = 0;
            for (char *q = ls; nf < 5; ) { fld[nf++] = q; char *t = nf < 5 ? strchr(q, '\t') : NULL; if (!t) break; *t = 0; q = t + 1; }
            // "ana (API)" também é da ana
            if (nf == 5 && (adm || (!strncmp(fld[1], me, ml) && (!fld[1][ml] || fld[1][ml] == ' ')))) {
                if (got++) sb_add(&b, ",", 1);
                sb_f(&b, "{\"ts\":%lld,\"user\":", atoll(fld[0])); sb_str(&b, fld[1]);
                sb_add(&b, ",\"ip\":", 6); sb_str(&b, fld[2]); sb_add(&b, ",\"action\":", 10); sb_str(&b, fld[3]);
                sb_add(&b, ",\"detail\":", 10); sb_str(&b, fld[4]); sb_add(&b, "}", 1);
            }
            end = ls;
        }
        free(all);
    }
    pthread_mutex_unlock(&aumx);
    sb_add(&b, "]}", 2);
    reply(c, 200, "application/json", b.p, b.n, NULL);
    free(b.p);
}

/* ---------- api ---------- */
static const char *app_state(const App *a) {
    if (a->deploying) return "building";
    if (a->want) return a->pid > 0 ? "running" : a->commit[0] ? "restarting" : "pending";
    return a->commit[0] ? "stopped" : "new";
}
static void overview(int c, const char *me) {
    sb b = {0};
    int adm = is_admin(me), nat = native_ok(me);
    pthread_mutex_lock(&gmx);
    sb_add(&b, "{\"me\":", 6); sb_str(&b, me); sb_f(&b, ",\"admin\":%d,\"native\":%d", adm, nat);
    sb_add(&b, ",\"panel_url\":", 13); sb_str(&b, cfg.panel_url);
    sb_f(&b, ",\"tools\":{\"git\":%d,\"podman\":%d,\"cloudflared\":%d,\"psql\":%d,\"mysql\":%d,\"pg_up\":%d,\"my_up\":%d},\"tunnel\":{\"id\":", tools.git, tools.podman, tools.cloudflared, tools.psql, tools.mysql, tools.pg_up, tools.my_up);
    sb_str(&b, tunnel_id); sb_f(&b, ",\"up\":%d},\"hook_host\":", tunnel_up); sb_str(&b, hook_host);
    sb_add(&b, ",\"apps\":[", 9);
    int first = 1;
    for (int i = 0; i < MAXAPP; i++) {
        App *a = &apps[i];
        if (!a->used || !can(me, a->owner)) continue;
        sb_add(&b, first ? "{\"id\":" : ",{\"id\":", first ? 6 : 7); first = 0;
        sb_str(&b, a->id);
#define JS(k, v) sb_add(&b, ",\"" k "\":", sizeof k + 3), sb_str(&b, v)
        JS("name", a->name); JS("owner", a->owner); JS("repo", a->repo); JS("branch", a->branch); JS("build", a->build); JS("start", a->start);
        JS("runtime", a->runtime); JS("rt", a->rt); JS("host", a->host); JS("db", a->db); JS("bucket", a->bucket); JS("volume", a->volume); JS("env", a->env);
        JS("commit", a->commit); JS("msg", a->msg); JS("last", a->last); JS("state", app_state(a)); JS("secret", a->secret); JS("upname", a->upname);
        int on; long long vis; stats_brief(a->id, &on, &vis);
        sb_f(&b, ",\"online\":%d,\"vis\":%lld,\"iport\":%d", on, vis, a->iport);
        sb_f(&b, ",\"port\":%d,\"cport\":%d,\"mem\":%d,\"expose\":%d,\"zip\":%d,\"autodeploy\":%d,\"has_token\":%d,\"deployed\":%lld,\"started\":%lld,\"restarts\":%d,\"hold\":%d,\"rel\":%lld}",
             a->port, a->cport, a->mem, a->expose, !a->repo[0], a->autodeploy, a->token[0] != 0, (long long)a->deployed, a->pid > 0 ? (long long)a->started : 0, a->restarts, a->hold, a->rel);
    }
    sb_add(&b, "],\"dbs\":[", 9); first = 1;
    for (int i = 0; i < MAXDB; i++) {
        Db *d = &dbs[i];
        if (!d->used || !can(me, d->owner)) continue;
        int pg = !strcmp(d->engine, "postgres");
        sb_add(&b, first ? "{\"id\":" : ",{\"id\":", first ? 6 : 7); first = 0;
        sb_str(&b, d->id); JS("name", d->name); JS("engine", d->engine); JS("owner", d->owner); JS("user", d->user); JS("password", d->pw);
        sb_f(&b, ",\"port\":%d,\"created\":%lld}", pg ? 5432 : 3306, (long long)d->created);
    }
    sb_add(&b, "],\"buckets\":[", 13); first = 1;
    for (int i = 0; i < MAXBK; i++) {
        Bucket *k = &bks[i];
        if (!k->used || !can(me, k->owner)) continue;
        sb_add(&b, first ? "{\"id\":" : ",{\"id\":", first ? 6 : 7); first = 0;
        sb_str(&b, k->id); JS("name", k->name); JS("owner", k->owner); JS("token", k->token);
        sb_f(&b, ",\"public\":%d,\"bytes\":%lld,\"files\":%lld,\"created\":%lld}", k->pub, k->bytes, k->files, (long long)k->created);
    }
    sb_add(&b, "],\"domains\":[", 13); first = 1;
    for (int i = 0; i < MAXDOM; i++) {
        if (!doms[i].used || !can(me, doms[i].owner)) continue;
        sb_add(&b, first ? "{\"name\":" : ",{\"name\":", first ? 8 : 9); first = 0;
        sb_str(&b, doms[i].name); JS("owner", doms[i].owner);
        sb_f(&b, ",\"cert\":%d,\"has_token\":%d}", doms[i].cert, doms[i].token[0] != 0);
    }
    sb_add(&b, "]}", 2);
    pthread_mutex_unlock(&gmx);
    reply(c, 200, "application/json", b.p, b.n, NULL);
    free(b.p);
}

static int valid_ident(const char *s, size_t max, const char *extra) {
    size_t n = strlen(s);
    if (!n || n > max) return 0;
    for (; *s; s++) if (!isalnum((unsigned char)*s) && !strchr(extra, *s)) return 0;
    return 1;
}
// aceita "dono/repo", "github.com/dono/repo" ou a URL completa; devolve "dono/repo"
static int norm_repo(const char *in, char *out, size_t cap) {
    char t[160]; snprintf(t, sizeof t, "%s", in); trim(t);
    char *s = t;
    if (!strncmp(s, "https://", 8)) s += 8; else if (!strncmp(s, "http://", 7)) s += 7;
    if (!strncmp(s, "github.com/", 11)) s += 11; else if (!strncmp(s, "git@github.com:", 15)) s += 15;
    size_t n = strlen(s);
    if (n > 4 && !strcmp(s + n - 4, ".git")) s[n -= 4] = 0;
    while (n && s[n-1] == '/') s[--n] = 0;
    char *sl = strchr(s, '/');
    if (!sl || strchr(sl + 1, '/') || sl == s || !sl[1]) return 0;
    for (char *p = s; *p; p++) if (!isalnum((unsigned char)*p) && !strchr("-_./", *p)) return 0;
    if (strstr(s, "..")) return 0;
    snprintf(out, cap, "%s", s);
    return 1;
}

static void app_expose(App *a, const char *me, char *warn, size_t wc) { // DNS + túnel para o host do app
    Domain d;
    pthread_mutex_lock(&gmx);
    Domain *p = dom_for(me, a->host);
    if (p) d = *p;
    pthread_mutex_unlock(&gmx);
    if (!p) { snprintf(warn, wc, "domínio não cadastrado"); return; }
    if (dns_route(&d, a->host, warn, wc) == 0) { warn[0] = 0; pthread_mutex_lock(&gmx); tunnel_dirty = 1; pthread_mutex_unlock(&gmx); }
}

static void api_app_save(int c, const Req *rq, const char *me) {
    char *f = read_body(c, rq, 24576);
    if (!f) { jerr(c, 400, "pedido inválido"); return; }
    char id[32], scope[12], repo_in[160], tok[128], dep[4], act[8], tmp[24], err[200] = "", source[8], ex[4], ptxt[12];
    App n; memset(&n, 0, sizeof n);
    fget(f, "id", id, sizeof id); fget(f, "scope", scope, sizeof scope);
    fget(f, "name", n.name, sizeof n.name); fget(f, "repo", repo_in, sizeof repo_in); fget(f, "branch", n.branch, sizeof n.branch);
    fget(f, "token", tok, sizeof tok); fget(f, "build", n.build, sizeof n.build); fget(f, "start", n.start, sizeof n.start);
    fget(f, "runtime", n.runtime, sizeof n.runtime); fget(f, "host", n.host, sizeof n.host); fget(f, "db", n.db, sizeof n.db); fget(f, "bucket", n.bucket, sizeof n.bucket);
    fget(f, "volume", n.volume, sizeof n.volume); fget(f, "env", n.env, sizeof n.env);
    fget(f, "cport", tmp, sizeof tmp); n.cport = atoi(tmp); fget(f, "mem", tmp, sizeof tmp); n.mem = atoi(tmp);
    fget(f, "autodeploy", dep, sizeof dep); n.autodeploy = dep[0] == '1'; fget(f, "deploy", act, sizeof act);
    fget(f, "source", source, sizeof source); fget(f, "expose", ex, sizeof ex); fget(f, "port", ptxt, sizeof ptxt);
    free(f);
    clean1(n.name); clean1(n.build); clean1(n.start); clean1(n.volume); trim(n.name);
    if (tok[0] && strcmp(tok, "-") && !valid_token(tok)) { jerr(c, 400, "Token inválido: use só letras, números e _ - . (copie o token inteiro, sem espaços)."); return; }
    char note[200] = "";
    if (!n.name[0]) { jerr(c, 400, "Digite um nome para a aplicação."); return; }
    if (!strcmp(source, "zip")) { n.repo[0] = 0; n.branch[0] = 0; n.autodeploy = 0; } // projeto por arquivo: sem GitHub
    else {
        if (!norm_repo(repo_in, n.repo, sizeof n.repo)) { jerr(c, 400, "Repositório inválido. Use dono/repositorio ou a URL do GitHub."); return; }
        if (!n.branch[0]) snprintf(n.branch, sizeof n.branch, "main");
        if (!valid_ident(n.branch, 60, "-_./") || strstr(n.branch, "..") || n.branch[0] == '-') { jerr(c, 400, "Branch inválida."); return; }
    }
    n.expose = ex[0] == '1';
    if (strcmp(n.runtime, "podman") && strcmp(n.runtime, "native")) snprintf(n.runtime, sizeof n.runtime, "auto");
    n.nat = native_ok(me);
    if (!n.nat) { // comandos de build/início rodam no servidor: só para quem tem esse direito; os demais ficam só com container
        snprintf(n.runtime, sizeof n.runtime, "podman"); n.build[0] = n.start[0] = 0;
        snprintf(note, sizeof note, "Seu usuário só pode rodar containers: coloque um Dockerfile na raiz do projeto.");
    }
    if (n.cport < 1 || n.cport > 65535) n.cport = 3000;
    if (n.mem < 64 || n.mem > 8192) n.mem = 512;
    if (n.volume[0] && (n.volume[0] != '/' || strpbrk(n.volume, ": \t"))) { jerr(c, 400, "O volume precisa ser um caminho absoluto dentro do container, como /data."); return; }
    for (char *s = n.host; *s; s++) *s = tolower((unsigned char)*s);
    trim(n.host);
    if (n.host[0] && !valid_host(n.host)) { jerr(c, 400, "Endereço inválido: use só letras minúsculas, números, pontos e hífens."); return; }
    // env: uma variável KEY=valor por linha; linhas inválidas são recusadas em vez de ignoradas
    { char *e = strdup(n.env), *sv, *l; n.env[0] = 0;
      for (l = strtok_r(e, "\n", &sv); l; l = strtok_r(NULL, "\n", &sv)) {
          l[strcspn(l, "\r")] = 0; if (!l[0]) continue;
          char *eq = strchr(l, '=');
          if (!eq || eq == l || (size_t)(eq - l) > 60 || !(isalpha((unsigned char)l[0]) || l[0] == '_')) { free(e); jerr(c, 400, "Variáveis de ambiente: use uma por linha, no formato NOME=valor."); return; }
          for (char *k = l; k < eq; k++) if (!isalnum((unsigned char)*k) && *k != '_') { free(e); jerr(c, 400, "Nome de variável inválido (só letras, números e _)."); return; }
          if (!strncmp(l, "PORT=", 5)) continue; // a porta é do painel
          if (strlen(n.env) + strlen(l) + 2 > sizeof n.env) { free(e); jerr(c, 400, "Variáveis de ambiente grandes demais."); return; }
          strcat(n.env, l); strcat(n.env, "\n");
      }
      free(e); }

    pthread_mutex_lock(&gmx);
    App *a = id[0] ? app_find(id) : NULL;
    if (id[0] && (!a || !can(me, a->owner))) { pthread_mutex_unlock(&gmx); jerr(c, 404, "aplicação não encontrada"); return; }
    const char *owner = !strcmp(scope, "shared") ? "shared" : me;
    if (a && !strcmp(scope, "") ) owner = a->owner;
    if (n.host[0]) {
        Domain *d = dom_for(me, n.host);
        if (!d) { pthread_mutex_unlock(&gmx); jerr(c, 400, "Esse domínio não está cadastrado para você. Adicione-o na aba Domínios."); return; }
        if (!strcmp(owner, "shared") && strcmp(d->owner, "shared")) { pthread_mutex_unlock(&gmx); jerr(c, 400, "Aplicação compartilhada só pode usar domínio compartilhado."); return; }
        for (int i = 0; i < MAXAPP; i++) if (apps[i].used && &apps[i] != a && !strcmp(apps[i].host, n.host)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Esse endereço já está em uso por outra aplicação."); return; }
    }
    if (n.db[0]) {
        Db *d = db_find(n.db);
        if (!d || !can(me, d->owner)) { pthread_mutex_unlock(&gmx); jerr(c, 400, "Banco de dados não encontrado."); return; }
        if (!strcmp(owner, "shared") && strcmp(d->owner, "shared")) { pthread_mutex_unlock(&gmx); jerr(c, 400, "Aplicação compartilhada só pode usar banco compartilhado."); return; }
    }
    if (n.bucket[0]) {
        Bucket *k = bk_find(n.bucket);
        if (!k || !can(me, k->owner)) { pthread_mutex_unlock(&gmx); jerr(c, 400, "Bucket não encontrado."); return; }
        if (!strcmp(owner, "shared") && strcmp(k->owner, "shared")) { pthread_mutex_unlock(&gmx); jerr(c, 400, "Aplicação compartilhada só pode usar bucket compartilhado."); return; }
    }
    int want_port = atoi(ptxt);
    if (want_port) {
        if (want_port < 1024 || want_port > 65535 || want_port == cfg.port) { pthread_mutex_unlock(&gmx); jerr(c, 400, "Porta inválida: use um número entre 1024 e 65535."); return; }
        for (int i = 0; i < MAXAPP; i++) if (apps[i].used && &apps[i] != a && (apps[i].port == want_port || apps[i].iport == want_port)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Essa porta já é de outra aplicação."); return; }
        if ((!a || a->port != want_port) && !port_free(want_port)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Essa porta já está em uso por outro programa do servidor."); return; }
    }
    int created = !a, oldport = a ? a->port : 0, oldexp = a ? a->expose : 0;
    if (created) {
        char base[28]; slug(n.name, base, sizeof base, '-');
        if (!base[0]) snprintf(base, sizeof base, "app");
        snprintf(n.id, sizeof n.id, "%s", base);
        for (int k = 2; app_find(n.id); k++) snprintf(n.id, sizeof n.id, "%.24s-%d", base, k);
        for (int i = 0; i < MAXAPP && !a; i++) if (!apps[i].used) a = &apps[i];
        if (!a) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Limite de aplicações atingido."); return; }
        n.port = want_port ? want_port : pick_port(); n.iport = pick_iport(); rand_hex(n.secret, 16); n.used = 1; n.want = 0;
        snprintf(n.last, sizeof n.last, "novo");
    } else { // preserva o estado de execução e o que o formulário não edita
        n.port = want_port ? want_port : a->port; n.iport = a->iport; snprintf(n.upname, sizeof n.upname, "%s", a->upname); n.want = a->want; n.pid = a->pid; n.pgid = a->pgid; n.pg_kill = a->pg_kill; n.started = a->started; n.nextstart = a->nextstart; n.term_at = a->term_at;
        n.fails = a->fails; n.restarts = a->restarts; n.deploying = a->deploying; n.stop_req = a->stop_req; n.respawn = a->respawn;
        n.deployed = a->deployed; n.used = 1; n.dstart = a->dstart; n.rel = a->rel; n.hold = a->hold;
        n.cand = a->cand; n.ndied = a->ndied; n.niport = a->niport; n.oiport = a->oiport; n.npid = a->npid; n.opid = a->opid; // troca em andamento
        n.nrel = a->nrel; n.orel = a->orel; n.nstarted = a->nstarted; n.o_term = a->o_term; n.o_kill = a->o_kill;
        snprintf(n.nrt, sizeof n.nrt, "%s", a->nrt); snprintf(n.nstart, sizeof n.nstart, "%s", a->nstart);
        snprintf(n.id, sizeof n.id, "%s", a->id); snprintf(n.secret, sizeof n.secret, "%s", a->secret); snprintf(n.commit, sizeof n.commit, "%s", a->commit);
        snprintf(n.msg, sizeof n.msg, "%s", a->msg); snprintf(n.rt, sizeof n.rt, "%s", a->rt); snprintf(n.last, sizeof n.last, "%s", a->last);
    }
    snprintf(n.owner, sizeof n.owner, "%s", owner);
    snprintf(n.token, sizeof n.token, "%s", tok[0] ? tok : created ? "" : a->token);
    if (!strcmp(tok, "-")) n.token[0] = 0; // "-" apaga o token salvo
    char oldhost[128] = ""; if (!created) snprintf(oldhost, sizeof oldhost, "%s", a->host);
    *a = n;
    app_save(a);
    if (strcmp(oldhost, n.host) || oldport != a->port) tunnel_dirty = 1;
    if (!created && a->pid > 0 && (oldport != a->port || oldexp != a->expose)) { kill(-a->pid, SIGTERM); a->term_at = time(NULL); a->respawn = 1; a->nextstart = 0; } // porta ou exposição mudou: religa já
    int do_deploy = act[0] == '1';
    if (do_deploy && deploy_start(a->id, "manual", 0)) do_deploy = 0;
    char host[128]; snprintf(host, sizeof host, "%s", a->host);
    pthread_mutex_unlock(&gmx);

    au_note("%s [%s]%s%s", n.name, n.id, created ? " criada" : " alterada", do_deploy ? " + deploy" : "");
    if (host[0] && strcmp(oldhost, host)) { App cp; App *cur; pthread_mutex_lock(&gmx); cur = app_find(n.id); if (cur) cp = *cur; pthread_mutex_unlock(&gmx); if (cur) app_expose(&cp, me, err, sizeof err); }
    sb o = {0};
    sb_f(&o, "{\"ok\":1,\"id\":\"%s\"", n.id);
    if (err[0] || note[0]) { sb_add(&o, ",\"warn\":", 8); sb_str(&o, err[0] ? err : note); }
    sb_add(&o, "}", 1);
    reply(c, 200, "application/json", o.p, o.n, NULL);
    free(o.p);
}

// id da query com checagem de acesso; devolve a cópia do app (travado só durante a cópia)
static int app_get(int c, const Req *rq, const char *me, App *out) {
    char id[32]; fget(rq->query, "id", id, sizeof id);
    pthread_mutex_lock(&gmx);
    App *a = app_find(id);
    int ok = a && can(me, a->owner);
    if (ok) *out = *a;
    pthread_mutex_unlock(&gmx);
    if (!ok) jerr(c, 404, "aplicação não encontrada");
    return ok;
}

static void api_app_action(int c, const Req *rq, const char *me, const char *act) {
    App cp; if (!app_get(c, rq, me, &cp)) return;
    pthread_mutex_lock(&gmx);
    App *a = app_find(cp.id);
    if (!a) { pthread_mutex_unlock(&gmx); jerr(c, 404, "aplicação não encontrada"); return; }
    if (!strcmp(act, "deploy")) {
        if (!tools.git) { pthread_mutex_unlock(&gmx); jerr(c, 503, "git não está instalado no servidor"); return; }
        if (deploy_start(a->id, "manual", 0)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Já existe um deploy em andamento."); return; }
    } else if (!strcmp(act, "rollback")) { // volta para uma versão guardada, sem build (a troca é igual à de um deploy: sem downtime)
        char rb[24]; fget(rq->query, "rel", rb, sizeof rb);
        long long rel = strspn(rb, "0123456789") == strlen(rb) ? atoll(rb) : 0; RelMeta m;
        if (rel <= 0 || rel_meta_read(a->id, rel, &m)) { pthread_mutex_unlock(&gmx); jerr(c, 404, "Essa versão não está mais guardada (só as últimas 3 de cada aplicação ficam)."); return; }
        if (rel == a->rel) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Essa já é a versão no ar."); return; }
        if (rel == a->orel && a->opid > 0) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Essa versão ainda está saindo do ar; tente de novo em alguns segundos."); return; }
        if (deploy_start(a->id, "rollback", rel)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Já existe um deploy em andamento."); return; }
        snprintf(cp.msg, sizeof cp.msg, "%.7s %s", m.commit, m.msg);
    } else if (!strcmp(act, "start")) {
        if (!a->commit[0]) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Faça o primeiro deploy antes de iniciar."); return; }
        a->want = 1; a->respawn = 0; a->nextstart = 0; a->fails = 0; app_save(a);
    } else if (!strcmp(act, "stop")) a->stop_req = 1;
    else if (!strcmp(act, "restart")) {
        if (!a->commit[0]) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Faça o primeiro deploy antes de reiniciar."); return; }
        a->want = 1; a->respawn = 1; a->nextstart = 0; a->fails = 0;
        if (a->pid > 0) { kill(-a->pid, SIGTERM); a->term_at = time(NULL); }
        app_save(a);
    }
    pthread_mutex_unlock(&gmx);
    if (!strcmp(act, "rollback")) au_note("%s [%s] para %s", cp.name, cp.id, cp.msg); else au_note("%s [%s]", cp.name, cp.id);
    jok(c);
}

static void api_app_delete(int c, const Req *rq, const char *me) {
    App cp; if (!app_get(c, rq, me, &cp)) return;
    pthread_mutex_lock(&gmx);
    App *a = app_find(cp.id);
    if (!a) { pthread_mutex_unlock(&gmx); jerr(c, 404, "aplicação não encontrada"); return; }
    if (a->deploying) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Espere o deploy terminar."); return; }
    pid_t gone[3] = {a->pid, a->opid, a->npid}; // a no ar, a que saía de uma troca recente e uma nova que não chegou a entrar
    for (int i = 0; i < 3; i++) if (gone[i] > 0) { kill(-gone[i], SIGKILL); waitpid(gone[i], NULL, 0); }
    a->pid = a->opid = a->npid = 0;
    a->used = 0; tunnel_dirty = 1;
    pthread_mutex_unlock(&gmx);
    if (tools.podman) { // limpa containers e imagens (de cada versão guardada e o nome antigo, sem versão) e o volume
        long long rels[64]; int nr = rel_list(cp.id, rels, 63); rels[nr++] = 0;
        if (cp.rel && cp.rel != rels[0]) rels[nr++] = cp.rel;
        for (int i = 0; i < nr; i++) {
            char n[64], im[96]; rel_ctr(n, sizeof n, cp.id, rels[i]); rel_image(im, sizeof im, cp.id, rels[i]);
            char *a1[] = {"podman", "rm", "-f", n, NULL}, *a2[] = {"podman", "rmi", "-f", im, NULL};
            quiet(a1, 30); quiet(a2, 30);
        }
        char v[64]; snprintf(v, sizeof v, "hs-%s-data", cp.id);
        char *a3[] = {"podman", "volume", "rm", "-f", v, NULL};
        quiet(a3, 30);
    }
    char d[PATH_MAX]; app_dir(d, sizeof d, cp.id); rm_rf(d);
    au_note("%s [%s]", cp.name, cp.id);
    jok(c);
}


// POST /api/app/upload?id=&name=  corpo = o arquivo (.zip ou .tar.gz); grava em streaming e dispara o deploy
#define UPLOAD_MAX (500LL << 20)
static void api_upload(int c, const Req *rq, const char *me) {
    char id[32], name[200], d[PATH_MAX], tmp[PATH_MAX + 16], fin[PATH_MAX + 16];
    fget(rq->query, "id", id, sizeof id); fget(rq->query, "name", name, sizeof name);
    pthread_mutex_lock(&gmx);
    App *a = app_find(id);
    int ok = a && can(me, a->owner) && !a->repo[0], busy = ok && a->deploying;
    pthread_mutex_unlock(&gmx);
    if (!ok) { jerr(c, 404, "aplicação não encontrada, ou ela usa GitHub em vez de arquivo"); return; }
    if (busy) { jerr(c, 409, "Já existe um deploy em andamento."); return; }
    if (rq->clen <= 0 || rq->clen > UPLOAD_MAX) { jerr(c, 413, "Arquivo vazio ou maior que 500 MB."); return; }
    app_dir(d, sizeof d, id); mkdirp(d);
    snprintf(tmp, sizeof tmp, "%s/upload.tmp", d); snprintf(fin, sizeof fin, "%s/upload.bin", d);
    if (body_to_file(c, rq, tmp)) { jerr(c, 500, "envio interrompido (disco cheio ou conexão perdida)"); return; }
    rename(tmp, fin);
    const char *base = strrchr(name, '/'); base = base ? base + 1 : name;
    pthread_mutex_lock(&gmx);
    if ((a = app_find(id))) { snprintf(a->upname, sizeof a->upname, "%s", base[0] ? base : "arquivo"); clean1(a->upname); app_save(a); }
    int rc = deploy_start(id, "upload", 0);
    pthread_mutex_unlock(&gmx);
    au_note("[%s] %s (%lld bytes)", id, base[0] ? base : "arquivo", rq->clen);
    if (rc) { jerr(c, 409, "Arquivo recebido, mas já havia um deploy em andamento. Clique em Deploy."); return; }
    jok(c);
}

// devolve o final (até max bytes) de um arquivo de texto; vazio se não existir
static void tail_reply(int c, const char *p, off_t max) {
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { reply(c, 200, "text/plain; charset=utf-8", "", 0, NULL); return; }
    off_t sz = lseek(fd, 0, SEEK_END), off = sz > max ? sz - max : 0;
    char *buf = malloc(max + 1);
    ssize_t n = pread(fd, buf, max, off);
    close(fd);
    reply(c, 200, "text/plain; charset=utf-8", buf, n > 0 ? n : 0, NULL);
    free(buf);
}
static void api_log(int c, const Req *rq, const char *me) {
    App cp; if (!app_get(c, rq, me, &cp)) return;
    char which[12], p[PATH_MAX]; fget(rq->query, "which", which, sizeof which);
    const char *f = !strcmp(which, "run") ? "run.log" : !strcmp(which, "hist") ? "history.tsv" : "deploy.log";
    dpath(p, sizeof p, "apps/%s/%s", cp.id, f);
    tail_reply(c, p, 40000);
}

/* ---------- logs ao vivo (SSE): GET /api/app/stream?id=&which=run|deploy ----------
   text/event-stream: primeiro "event: reset" com o final atual do arquivo, depois cada pedaço novo como mensagem comum. O arquivo é
   relido a cada 0,4 s; se encolheu (um deploy novo trunca o deploy.log) ou foi trocado (o run.log girou), manda reset de novo.
   Uma conexão dura até 30 min (o navegador reconecta sozinho); no máximo SSE_MAX abertas, porque cada uma ocupa uma thread. */
#define SSE_MAX 24
#define SSE_TAIL 16384
static int nsse;
static int sse_send(int c, const char *ev, const char *p, size_t n) {
    sb b = {0};
    if (ev) sb_f(&b, "event: %s\n", ev);
    // cada linha vira "data: ..." e o navegador junta as linhas com \n (o \n do fim também volta); \r é fim de linha no SSE: sai
    for (const char *s = p, *e = p + n;;) {
        const char *nl = memchr(s, '\n', e - s), *le = nl ? nl : e;
        LIT(&b, "data: ");
        for (const char *q = s; q < le;) { const char *r = memchr(q, '\r', le - q); if (!r) r = le; sb_add(&b, q, r - q); q = r < le ? r + 1 : le; }
        LIT(&b, "\n");
        if (!nl) break;
        s = nl + 1;
    }
    LIT(&b, "\n");
    int r = send_all(c, b.p, b.n);
    free(b.p);
    return r;
}
static size_t utf8_cut(const char *p, size_t n) { // até onde dá para mandar sem cortar um caractere UTF-8 no meio
    size_t i = n, back = 0;
    while (i > 0 && back < 3 && ((unsigned char)p[i - 1] & 0xC0) == 0x80) { i--; back++; }
    if (!i) return n;
    unsigned char lead = p[i - 1];
    size_t need = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 1;
    return need > 1 && back + 1 < need ? i - 1 : n;
}
static void api_stream(int c, const Req *rq, const char *me) {
    App cp; if (!app_get(c, rq, me, &cp)) return;
    char which[12], p[PATH_MAX]; fget(rq->query, "which", which, sizeof which);
    dpath(p, sizeof p, "apps/%s/%s", cp.id, !strcmp(which, "run") ? "run.log" : "deploy.log");
    if (__atomic_add_fetch(&nsse, 1, __ATOMIC_RELAXED) > SSE_MAX) { __atomic_fetch_sub(&nsse, 1, __ATOMIC_RELAXED); jerr(c, 503, "Muitos logs ao vivo abertos ao mesmo tempo; feche alguma aba."); return; }
    static const char hd[] = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\n"
                             "X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\nretry: 3000\n\n";
    char *buf = malloc(65536);
    au_code = 200;
    off_t off = 0; ino_t ino = 0; size_t carry = 0; int started = 0, skipline = 0;
    time_t ping = time(NULL) + 15, end = time(NULL) + 1800;
    if (!buf || send_all(c, hd, sizeof hd - 1)) goto done;
    while (!quit && time(NULL) < end) {
        struct stat st; int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0 && fstat(fd, &st)) { close(fd); fd = -1; }
        off_t size = fd >= 0 ? st.st_size : 0; ino_t in = fd >= 0 ? st.st_ino : 0;
        int first = !started || in != ino || size < off; // primeira vez, arquivo trocado ou truncado: recomeça do final
        if (first) { off = size > SSE_TAIL ? size - SSE_TAIL : 0; ino = in; carry = 0; skipline = off > 0; }
        while (fd >= 0 && off < size) {
            ssize_t n = pread(fd, buf + carry, 65536 - carry, off);
            if (n <= 0) break;
            off += n;
            size_t tot = carry + n, from = 0;
            if (skipline) { char *nl = memchr(buf, '\n', tot); if (!nl) { carry = 0; continue; } from = nl - buf + 1; skipline = 0; } // começou no meio de uma linha
            size_t cut = from + utf8_cut(buf + from, tot - from);
            if (cut > from || first) { if (sse_send(c, first ? "reset" : NULL, buf + from, cut - from)) { close(fd); goto done; } first = 0; }
            carry = tot - cut; memmove(buf, buf + cut, carry);
        }
        if (fd >= 0) close(fd);
        if (first && sse_send(c, "reset", "", 0)) goto done; // arquivo vazio ou inexistente: a tela também esvazia
        started = 1;
        if (time(NULL) >= ping) { if (send_all(c, ": ping\n\n", 8)) goto done; ping = time(NULL) + 15; } // proxies não derrubam conexão parada
        struct pollfd pf = {c, POLLIN | POLLRDHUP, 0};
        if (poll(&pf, 1, 400) > 0) { char t[256]; ssize_t r = recv(c, t, sizeof t, MSG_DONTWAIT); if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) || (pf.revents & (POLLRDHUP | POLLHUP | POLLERR))) goto done; }
    }
done:
    free(buf);
    __atomic_fetch_sub(&nsse, 1, __ATOMIC_RELAXED);
}

/* ---------- histórico de deploys (todas as aplicações do usuário, mais recentes primeiro) ---------- */
typedef struct { long long ts, rel; long secs; char app[32], sha[8], trig[12], res[8], msg[160]; } Dep; // rel: versão guardada daquele deploy
static int cmp_dep(const void *a, const void *b) { long long x = ((const Dep *)a)->ts, y = ((const Dep *)b)->ts; return x < y ? 1 : x > y ? -1 : 0; }
// GET /api/deploys?app=<id|vazio>&limit=N  ->  {"building":[...],"deploys":[...]}
static void api_deploys(int c, const Req *rq, const char *me) {
    char want[32], lim[8]; fget(rq->query, "app", want, sizeof want); fget(rq->query, "limit", lim, sizeof lim);
    int limit = atoi(lim); if (limit < 1 || limit > 300) limit = 100;
    static const int PER_APP = 150;
    struct { char id[32], name[64]; time_t since; int building, nrel; long long cur, rels[16]; } vis[MAXAPP]; int nv = 0;
    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXAPP; i++) {
        App *a = &apps[i];
        if (!a->used || !can(me, a->owner) || (want[0] && strcmp(want, a->id))) continue;
        snprintf(vis[nv].id, 32, "%s", a->id); snprintf(vis[nv].name, 64, "%s", a->name); vis[nv].building = a->deploying; vis[nv].since = a->dstart; vis[nv].cur = a->rel; nv++;
    }
    pthread_mutex_unlock(&gmx);
    for (int i = 0; i < nv; i++) vis[i].nrel = rel_list(vis[i].id, vis[i].rels, 16); // versões guardadas: dá para voltar a elas
    Dep *all = malloc(sizeof(Dep) * PER_APP * (size_t)(nv > 0 && nv <= MAXAPP ? nv : 1)); size_t na = 0;
    for (int i = 0; i < nv; i++) {
        char p[PATH_MAX]; dpath(p, sizeof p, "apps/%s/history.tsv", vis[i].id);
        FILE *f = fopen(p, "r"); if (!f) continue;
        fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, sz > 65536 ? sz - 65536 : 0, SEEK_SET); // só o final: as linhas mais novas
        char l[600]; Dep ring[150]; int rn = 0;
        if (sz > 65536 && !fgets(l, sizeof l, f)) { fclose(f); continue; } // primeira linha pode estar cortada: descarta
        while (fgets(l, sizeof l, f)) {
            char *fld[7]; int k = 0; l[strcspn(l, "\r\n")] = 0;
            for (char *t = l; k < 7; ) { fld[k++] = t; char *tb = strchr(t, '\t'); if (!tb) break; *tb = 0; t = tb + 1; }
            if (k < 6) continue;
            Dep *d = &ring[rn++ % PER_APP];
            d->ts = atoll(fld[0]); snprintf(d->sha, sizeof d->sha, "%s", fld[1]); snprintf(d->trig, sizeof d->trig, "%s", fld[2]); snprintf(d->res, sizeof d->res, "%s", fld[3]);
            snprintf(d->msg, sizeof d->msg, "%s", fld[4]); d->secs = atol(fld[5]); snprintf(d->app, sizeof d->app, "%s", vis[i].id);
            d->rel = k > 6 ? atoll(fld[6]) : 0; // histórico de antes das versões: 6 colunas
        }
        fclose(f);
        for (int k = 0; k < rn && k < PER_APP; k++) all[na++] = ring[k];
    }
    qsort(all, na, sizeof(Dep), cmp_dep);
    sb b = {0}; SBS(&b, "{\"building\":["); int first = 1;
    for (int i = 0; i < nv; i++) if (vis[i].building) {
        sb_add(&b, first ? "{\"app\":" : ",{\"app\":", first ? 7 : 8); first = 0; sb_str(&b, vis[i].id);
        sb_add(&b, ",\"name\":", 8); sb_str(&b, vis[i].name); sb_f(&b, ",\"since\":%lld}", (long long)vis[i].since);
    }
    SBS(&b, "],\"deploys\":[");
    for (size_t i = 0; i < na && i < (size_t)limit; i++) {
        Dep *d = &all[i]; const char *nm = d->app; char lp[PATH_MAX]; int kept = 0, cur = 0;
        for (int k = 0; k < nv; k++) if (!strcmp(vis[k].id, d->app)) {
            nm = vis[k].name; cur = d->rel && d->rel == vis[k].cur;
            for (int r = 0; r < vis[k].nrel && d->rel; r++) if (vis[k].rels[r] == d->rel) kept = 1;
        }
        dpath(lp, sizeof lp, "apps/%s/deploys/%lld.log", d->app, d->ts);
        sb_add(&b, i ? ",{\"app\":" : "{\"app\":", i ? 8 : 7); sb_str(&b, d->app);
        sb_add(&b, ",\"name\":", 8); sb_str(&b, nm); sb_add(&b, ",\"sha\":", 7); sb_str(&b, d->sha); sb_add(&b, ",\"trig\":", 8); sb_str(&b, d->trig);
        sb_add(&b, ",\"res\":", 7); sb_str(&b, d->res); sb_add(&b, ",\"msg\":", 7); sb_str(&b, d->msg);
        sb_f(&b, ",\"ts\":%lld,\"secs\":%ld,\"log\":%d,\"rel\":%lld,\"current\":%d}", d->ts, d->secs, !access(lp, R_OK), kept && !strcmp(d->res, "ok") ? d->rel : 0, cur);
    }
    sb_add(&b, "]}", 2);
    free(all);
    reply(c, 200, "application/json", b.p, b.n, NULL);
    free(b.p);
}
// GET /api/deploy/log?id=&ts=  -> o log daquele deploy (guardado desde que o histórico passou a arquivar; os mais antigos não têm)
static void api_deploy_log(int c, const Req *rq, const char *me) {
    App cp; if (!app_get(c, rq, me, &cp)) return;
    char ts[16], p[PATH_MAX]; fget(rq->query, "ts", ts, sizeof ts);
    if (!ts[0] || strspn(ts, "0123456789") != strlen(ts)) { jerr(c, 400, "deploy inválido"); return; }
    dpath(p, sizeof p, "apps/%s/deploys/%s.log", cp.id, ts);
    if (!reg_file(p)) { jerr(c, 404, "O log deste deploy não foi guardado (só os últimos 30 de cada aplicação ficam salvos)."); return; }
    tail_reply(c, p, 200000);
}

static void api_webhook_create(int c, const Req *rq, const char *me) { // cria o webhook no GitHub usando o token do app
    App cp; if (!app_get(c, rq, me, &cp)) return;
    pthread_mutex_lock(&gmx); char hh[128]; snprintf(hh, sizeof hh, "%s", hook_host); pthread_mutex_unlock(&gmx);
    if (!hh[0]) { jerr(c, 409, "Defina o endereço público de webhooks em Configurações antes."); return; }
    if (!cp.token[0]) { jerr(c, 409, "Salve um token do GitHub (permissão de webhooks) neste app."); return; }
    char body[600];
    snprintf(body, sizeof body, "{\"name\":\"web\",\"active\":true,\"events\":[\"push\"],\"config\":{\"url\":\"https://%s/hook/%s\",\"content_type\":\"json\",\"secret\":\"%s\",\"insecure_ssl\":\"0\"}}", hh, cp.id, cp.secret);
    sb cf = {0};
    char gu[200], gh[200]; snprintf(gu, sizeof gu, "https://api.github.com/repos/%s/hooks", cp.repo); snprintf(gh, sizeof gh, "Authorization: Bearer %s", cp.token);
    SBS(&cf, "silent\nmax-time = 25\nurl = "); cfq(&cf, gu);
    SBS(&cf, "\nrequest = \"POST\"\nheader = "); cfq(&cf, gh);
    SBS(&cf, "\nheader = \"Accept: application/vnd.github+json\"\nheader = \"User-Agent: homelab-hosting\"\ndata = "); cfq(&cf, body);
    SBS(&cf, "\n");
    sb o = {0};
    char *av[] = {"curl", "-K", "-", NULL};
    capture(av, &o, cf.p, 30);
    free(cf.p);
    char gm[160] = "", m[220];
    if (o.p && (strstr(o.p, "\"type\": \"Repository\"") || strstr(o.p, "\"type\":\"Repository\""))) { free(o.p); au_note("%s [%s] em %s", cp.name, cp.id, cp.repo); jok(c); return; }
    if (o.p) jfind(o.p, "message", gm, sizeof gm);
    snprintf(m, sizeof m, "GitHub recusou: %s", gm[0] ? gm : "sem resposta");
    free(o.p);
    jerr(c, 409, !strcmp(gm, "Validation Failed") ? "O webhook já existe nesse repositório (ou a URL é inválida)." : m);
}

static void api_domain_add(int c, const Req *rq, const char *me) {
    char *f = read_body(c, rq, 2048);
    if (!f) { jerr(c, 400, "pedido inválido"); return; }
    char name[128], scope[12], tok[96]; Domain n; memset(&n, 0, sizeof n);
    fget(f, "name", name, sizeof name); fget(f, "scope", scope, sizeof scope); fget(f, "token", tok, sizeof tok);
    free(f);
    trim(name); for (char *s = name; *s; s++) *s = tolower((unsigned char)*s);
    if (!valid_host(name)) { jerr(c, 400, "Domínio inválido. Digite algo como meusite.com.br."); return; }
    if (!tok[0]) { jerr(c, 400, "Informe um token do Cloudflare com permissão de editar DNS nessa zona."); return; }
    if (!valid_token(tok)) { jerr(c, 400, "Token inválido: use só letras, números e _ - . (copie o token inteiro, sem espaços)."); return; }
    snprintf(n.name, sizeof n.name, "%s", name); snprintf(n.token, sizeof n.token, "%s", tok);
    sb o = {0}; char pth[200], zid[40], err[200];
    snprintf(pth, sizeof pth, "/zones?name=%s", name);
    cf_api(&n, "GET", pth, NULL, &o);
    const char *r = o.p ? jarr(o.p, "result") : NULL;
    int ok = r && jfind(r, "id", zid, sizeof zid);
    if (!ok) { cf_err(&o, err, sizeof err); free(o.p); jerr(c, 400, err); return; }
    free(o.p);
    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXDOM; i++) if (doms[i].used && !strcmp(doms[i].name, name)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Esse domínio já está cadastrado."); return; }
    Domain *d = NULL; for (int i = 0; i < MAXDOM && !d; i++) if (!doms[i].used) d = &doms[i];
    if (!d) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Limite de domínios atingido."); return; }
    *d = n; d->used = 1; snprintf(d->owner, sizeof d->owner, "%s", !strcmp(scope, "shared") ? "shared" : me);
    dom_save();
    pthread_mutex_unlock(&gmx);
    au_note("%s%s", name, !strcmp(scope, "shared") ? " compartilhado" : "");
    jok(c);
}
static void api_domain_delete(int c, const Req *rq, const char *me) {
    char name[128]; fget(rq->query, "name", name, sizeof name);
    pthread_mutex_lock(&gmx);
    Domain *d = NULL; for (int i = 0; i < MAXDOM; i++) if (doms[i].used && !strcmp(doms[i].name, name)) d = &doms[i];
    if (!d || !can(me, d->owner)) { pthread_mutex_unlock(&gmx); jerr(c, 404, "domínio não encontrado"); return; }
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used && dom_for(me, apps[i].host) == d) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Há aplicações usando esse domínio."); return; }
    if (hook_host[0] && dom_for(me, hook_host) == d) { pthread_mutex_unlock(&gmx); jerr(c, 409, "O endereço de webhooks usa esse domínio."); return; }
    d->used = 0; dom_save();
    pthread_mutex_unlock(&gmx);
    au_note("%s", name);
    jok(c);
}
static void api_settings(int c, const Req *rq, const char *me) {
    if (!is_admin(me)) { jerr(c, 403, "Só o administrador altera isto."); return; }
    char *f = read_body(c, rq, 1024);
    if (!f) { jerr(c, 400, "pedido inválido"); return; }
    char h[128], err[200] = ""; fget(f, "hook_host", h, sizeof h);
    free(f);
    trim(h); for (char *s = h; *s; s++) *s = tolower((unsigned char)*s);
    Domain d, *p = NULL;
    if (h[0]) {
        if (!valid_host(h)) { jerr(c, 400, "Endereço inválido."); return; }
        pthread_mutex_lock(&gmx); p = dom_for(me, h); if (p) d = *p; pthread_mutex_unlock(&gmx);
        if (!p) { jerr(c, 400, "Esse domínio não está cadastrado para você."); return; }
        if (dns_route(&d, h, err, sizeof err)) { jerr(c, 500, err); return; }
    }
    pthread_mutex_lock(&gmx);
    snprintf(hook_host, sizeof hook_host, "%s", h); tunnel_dirty = 1; settings_save();
    pthread_mutex_unlock(&gmx);
    au_note("endereço de webhooks: %s", h[0] ? h : "(nenhum)");
    jok(c);
}

// POST /hook/<id>: push do GitHub com assinatura HMAC; dispara deploy se a branch for a do app
static void api_hook(int c, const Req *rq) {
    const char *id = rq->path + 6;
    char *body = read_body(c, rq, 2 << 20);
    if (!body) { jerr(c, 413, "corpo inválido ou grande demais"); return; }
    char want[65], sig[80], ref[100], br[80];
    pthread_mutex_lock(&gmx);
    App *a = app_find(id);
    if (!a || !a->secret[0]) { pthread_mutex_unlock(&gmx); free(body); jerr(c, 404, "não encontrado"); return; }
    hmac_hex(a->secret, (uint8_t *)body, rq->clen, want);
    snprintf(sig, sizeof sig, "sha256=%s", want);
    int good = ct_eq(sig, rq->sig);
    snprintf(br, sizeof br, "refs/heads/%s", a->branch);
    int ad = a->autodeploy, hold = a->hold;
    pthread_mutex_unlock(&gmx);
    if (!good) { free(body); jerr(c, 401, "assinatura inválida"); return; }
    if (!strcmp(rq->event, "ping")) { free(body); reply(c, 200, "text/plain", "pong", 4, NULL); return; }
    jfind(body, "ref", ref, sizeof ref);
    free(body);
    if (strcmp(rq->event, "push") || strcmp(ref, br) || !ad) { reply(c, 200, "text/plain", "ignorado", 8, NULL); return; }
    if (hold) { reply(c, 200, "text/plain", "ignorado: rollback ativo (faça um deploy manual para voltar ao automático)", 76, NULL); return; }
    pthread_mutex_lock(&gmx); int rc = deploy_start(id, "webhook", 0); pthread_mutex_unlock(&gmx);
    if (!rc) audit("github", rq->ip, "deploy", "[%s] push em %s (webhook)", id, ref + 11);
    reply(c, 200, "text/plain", rc ? "ocupado" : "deploy iniciado", rc ? 7 : 15, NULL);
}

void route(int c, Req *rq) {
    const char *p = rq->path;
    int post = !strcmp(rq->method, "POST");
    if (rq->public) { // pelo túnel só entra o webhook
        if (post && !strncmp(p, "/hook/", 6)) api_hook(c, rq); else jerr(c, 404, "não encontrado");
        return;
    }
    if (post && !strncmp(p, "/hook/", 6)) { api_hook(c, rq); return; }
    if (post && (!strcmp(p, "/api/login") || !strcmp(p, "/api/logout"))) { // login próprio (ver dash_login), antes da checagem de sessão
        if (strcmp(rq->xhr, "hosting")) { jerr(c, 403, "origem não permitida"); return; }
        dash_login(c, rq, !strcmp(p, "/api/logout")); return;
    }
    if (!post && !strncmp(p, "/b/", 3)) { bk_public(c, rq); return; }
    if (strncmp(p, "/api/", 5)) { serve_static(c, rq); return; }
    scope_bk[0] = 0;
    const char *me = auth(rq);
    if (!me && !strncmp(p, "/api/bucket/", 12)) me = bk_scoped(rq->authz); // token de bucket (o que o app recebe em BUCKET_TOKEN)
    if (!me) { jerr(c, 401, "faça login no painel"); return; }
    if (scope_bk[0] && strcmp(p, "/api/bucket/list") && strcmp(p, "/api/bucket/file") && strcmp(p, "/api/bucket/upload") && strcmp(p, "/api/bucket/rm") && strcmp(p, "/api/bucket/mv") && strcmp(p, "/api/bucket/mkdir")) { jerr(c, 403, "o token do bucket só serve para listar, ler, enviar, mover e apagar arquivos dele"); return; }
    if (post && strcmp(rq->xhr, "hosting")) { jerr(c, 403, "origem não permitida"); return; } // bloqueia POST cruzado vindo de outro app/porta
    if (!strcmp(p, "/api/me")) { char b[64]; int n = snprintf(b, sizeof b, "{\"ok\":1,\"user\":\"%s\"}", me); reply(c, 200, "application/json", b, n, NULL); return; }
    if (!strcmp(p, "/api/overview")) { overview(c, me); return; }
    if (!strcmp(p, "/api/stats")) { api_stats(c, rq, me); return; }
    if (!strcmp(p, "/api/app/log")) { api_log(c, rq, me); return; }
    if (!strcmp(p, "/api/app/stream")) { api_stream(c, rq, me); return; }
    if (!strcmp(p, "/api/deploys")) { api_deploys(c, rq, me); return; }
    if (!strcmp(p, "/api/deploy/log")) { api_deploy_log(c, rq, me); return; }
    if (!strcmp(p, "/api/db/view")) { api_db_view(c, rq, me); return; }
    if (!strcmp(p, "/api/bucket/list")) { api_bk_list(c, rq, me); return; }
    if (!strcmp(p, "/api/bucket/file")) { api_bk_file(c, rq, me); return; }
    if (!strcmp(p, "/api/audit")) { audit_reply(c, rq, me); return; }
    // ações que mudam algo: o handler responde e, se deu certo (2xx), fica registrado no log de auditoria
    static const struct { const char *path, *act; } MUT[] = {
        {"/api/app/save", "app-salvo"}, {"/api/app/upload", "app-arquivo"}, {"/api/app/delete", "app-apagado"}, {"/api/app/webhook", "webhook-criado"},
        {"/api/app/deploy", "deploy"}, {"/api/app/rollback", "rollback"}, {"/api/app/start", "app-iniciado"}, {"/api/app/stop", "app-parado"}, {"/api/app/restart", "app-reiniciado"},
        {"/api/db/create", "banco-criado"}, {"/api/db/delete", "banco-apagado"}, {"/api/db/sql", "sql"},
        {"/api/bucket/create", "bucket-criado"}, {"/api/bucket/update", "bucket-alterado"}, {"/api/bucket/delete", "bucket-apagado"},
        {"/api/bucket/upload", "bucket-envio"}, {"/api/bucket/rm", "bucket-exclusao"}, {"/api/bucket/mv", "bucket-movido"}, {"/api/bucket/mkdir", "bucket-pasta"},
        {"/api/domain/add", "dominio-adicionado"}, {"/api/domain/delete", "dominio-removido"}, {"/api/settings", "configuracoes"}, {NULL, NULL}};
    const char *act = NULL;
    for (int i = 0; post && MUT[i].path && !act; i++) if (!strcmp(p, MUT[i].path)) act = MUT[i].act;
    if (!act) { jerr(c, 404, "rota inexistente"); return; }
    au_code = 0; au_det[0] = 0;
    if (!strcmp(p, "/api/app/save")) api_app_save(c, rq, me);
    else if (!strcmp(p, "/api/app/upload")) api_upload(c, rq, me);
    else if (!strcmp(p, "/api/app/delete")) api_app_delete(c, rq, me);
    else if (!strcmp(p, "/api/app/webhook")) api_webhook_create(c, rq, me);
    else if (!strncmp(p, "/api/app/", 9)) api_app_action(c, rq, me, p + 9);
    else if (!strcmp(p, "/api/db/create")) api_db_create(c, rq, me);
    else if (!strcmp(p, "/api/db/delete")) api_db_delete(c, rq, me);
    else if (!strcmp(p, "/api/db/sql")) api_db_sql(c, rq, me);
    else if (!strcmp(p, "/api/bucket/create")) api_bk_create(c, rq, me);
    else if (!strcmp(p, "/api/bucket/update")) api_bk_update(c, rq, me);
    else if (!strcmp(p, "/api/bucket/delete")) api_bk_delete(c, rq, me);
    else if (!strcmp(p, "/api/bucket/upload")) api_bk_upload(c, rq, me);
    else if (!strncmp(p, "/api/bucket/", 12)) api_bk_ops(c, rq, me, p + 12);
    else if (!strcmp(p, "/api/domain/add")) api_domain_add(c, rq, me);
    else if (!strcmp(p, "/api/domain/delete")) api_domain_delete(c, rq, me);
    else api_settings(c, rq, me);
    // arquivos que um app mexe no próprio bucket (token BUCKET_TOKEN) não entram: seriam milhares de linhas sem valor
    if (au_code >= 200 && au_code < 300 && !scope_bk[0]) {
        char who[48]; snprintf(who, sizeof who, "%s%s", me, rq->authz[0] ? " (API)" : "");
        char idq[48] = ""; fget(rq->query, "id", idq, sizeof idq);
        audit(who, rq->ip, act, "%s", au_det[0] ? au_det : idq);
    }
}
