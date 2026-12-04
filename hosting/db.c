#include "hosting.h"

/* ---------- bancos (postgres e mariadb locais, pelo socket unix) ---------- */
/* Administrador dos bancos. Modo seguro: data/pgpass e data/mysql.cnf (0600, criados por deploy/db-admin.sh) guardam a senha de um
   usuário "hosting_admin" que entra por TCP no loopback; como data/ fica fora do alcance do sandbox, os apps nativos não têm como
   usar o banco como administrador. Sem esses arquivos vale o modo ANTIGO: o usuário do serviço entra pelo socket local (peer),
   o que qualquer processo desse mesmo usuário também consegue. */
static int db_creds(const char *engine, char *path, size_t cap) {
    dpath(path, cap, "%s", !strcmp(engine, "postgres") ? "pgpass" : "mysql.cnf");
    return !access(path, R_OK);
}
int db_run(const char *engine, const char *sql_in, const char *probe, sb *out, int to) { // probe: consulta curta pelo argv (sem segredo); senão o SQL vem no stdin
    char *av[16], cf[PATH_MAX + 32]; int n = 0, creds = db_creds(engine, cf, sizeof cf);
    if (!strcmp(engine, "postgres")) {
        av[n++] = "psql"; av[n++] = "-X";
        if (creds) { av[n++] = "-h"; av[n++] = "127.0.0.1"; av[n++] = "-U"; av[n++] = "hosting_admin"; }
        if (probe) { av[n++] = "-d"; av[n++] = "postgres"; av[n++] = "-Atc"; av[n++] = (char *)probe; }
        else { av[n++] = "-q"; av[n++] = "-v"; av[n++] = "ON_ERROR_STOP=1"; av[n++] = "-d"; av[n++] = "postgres"; av[n++] = "-f"; av[n++] = "-"; }
    } else {
        char opt[PATH_MAX + 40]; snprintf(opt, sizeof opt, "--defaults-extra-file=%s", cf);
        av[n++] = tools.mybin;
        if (creds) av[n++] = opt; // precisa ser o primeiro argumento
        av[n++] = "--batch";
        if (probe) { av[n++] = "-e"; av[n++] = (char *)probe; }
    }
    av[n] = NULL;
    return capture(av, out, sql_in, to);
}
static int db_sql(const char *engine, const char *sql, sb *out) { // o SQL leva a senha do banco: vai pelo stdin, porque o argv qualquer usuário do servidor lê em /proc
    char in[800]; snprintf(in, sizeof in, "%s;\n", sql);
    return db_run(engine, in, NULL, out, 30);
}
static int db_up(const char *engine) { return !strcmp(engine, "postgres") ? tools.pg_up : tools.my_up; }

/* ---------- explorador de bancos: roda SQL como o PRÓPRIO usuário do banco (nunca como o administrador) ----------
   O usuário h_<nome> só enxerga o banco dele, então navegar e consultar no painel não dá acesso ao resto do servidor de banco.
   Cuidado com meta-comandos: `psql -c '\! cmd'` e o `\!`/`system` do cliente do MySQL executam shell. No psql o SQL vai por -c com um
   espaço na frente (assim nunca começa com "\"); no MySQL o console livre só vale para quem já pode rodar comandos no servidor. */
#define SQL_MAX 20000
#define GRID_ROWS 1000 // linhas devolvidas por consulta (o resto vira "truncated")
static int db_user_run(const Db *d, const char *sql, int ro, sb *out) {
    int pg = !strcmp(d->engine, "postgres");
    char *env[210], e1[80], e2[120], *av[24], *q = NULL, *in = NULL; int ne = 0, n = 0;
    RunOpt o = {.fd = -1, .out = out, .to = 30};
    if (pg) {
        snprintf(e1, sizeof e1, "PGPASSWORD=%s", d->pw);
        snprintf(e2, sizeof e2, "PGOPTIONS=-c statement_timeout=20000%s", ro ? " -c default_transaction_read_only=on" : "");
        env[ne++] = e1; env[ne++] = e2; env[ne++] = "PGCONNECT_TIMEOUT=5";
        q = malloc(strlen(sql) + 2); q[0] = ' '; strcpy(q + 1, sql); // o espaço é a guarda contra "\!"
        char *a[] = {"psql", "-X", "-h", "127.0.0.1", "-U", (char *)d->user, "-d", (char *)d->user, "--csv", "-P", "null=\001", "-v", "ON_ERROR_STOP=1", "-c", q, NULL};
        for (int i = 0; a[i]; i++) av[n++] = a[i];
    } else {
        snprintf(e1, sizeof e1, "MYSQL_PWD=%s", d->pw);
        env[ne++] = e1;
        size_t l = strlen(sql) + 160; in = malloc(l);
        snprintf(in, l, "SET SESSION max_statement_time=20;\n%s%s\n", ro ? "SET SESSION TRANSACTION READ ONLY;\n" : "", sql);
        o.in = in;
        char *a[] = {tools.mybin, "-h", "127.0.0.1", "-P", "3306", "-u", (char *)d->user, "-D", (char *)d->user, "--batch", NULL};
        for (int i = 0; a[i]; i++) av[n++] = a[i];
    }
    av[n] = NULL;
    for (char **e = environ; *e && ne < 205; e++) env[ne++] = *e;
    env[ne] = NULL; o.env = env;
    int rc = run(av, &o);
    free(q); free(in);
    return rc;
}

// quantos comandos há no texto (ignora ; dentro de aspas, comentários e $$...$$ do PostgreSQL)
static int sql_count(const char *s, int pg) {
    int n = 0, has = 0;
    while (*s) {
        char ch = *s;
        if (ch == '\'' || ch == '"' || (!pg && ch == '`')) {
            has = 1; s++;
            while (*s) {
                if (*s == ch) { if (s[1] == ch) { s += 2; continue; } break; }
                if (!pg && *s == '\\' && s[1]) s++;
                s++;
            }
            if (*s) s++;
        } else if ((ch == '-' && s[1] == '-') || (!pg && ch == '#')) { while (*s && *s != '\n') s++; }
        else if (ch == '/' && s[1] == '*') { s += 2; while (*s && !(*s == '*' && s[1] == '/')) s++; if (*s) s += 2; }
        else if (pg && ch == '$') {
            size_t tl = 1; while (isalnum((unsigned char)s[tl]) || s[tl] == '_') tl++;
            if (s[tl] == '$') { // $tag$ ... $tag$
                char tag[64]; size_t k = tl + 1 < sizeof tag ? tl + 1 : sizeof tag - 1; memcpy(tag, s, k); tag[k] = 0;
                const char *e = strstr(s + k, tag); has = 1;
                s = e ? e + k : s + strlen(s);
            } else { has = 1; s++; }
        } else if (ch == ';') { if (has) n++; has = 0; s++; }
        else { if (!isspace((unsigned char)ch)) has = 1; s++; }
    }
    return n + has;
}

// saída do cliente (CSV do psql ou TSV do mariadb --batch) -> "columns":[...],"rows":[[...]]; NULL vira null
static void cell_json(sb *o, const char *v, size_t n, int csv, int esc) {
    if ((csv && n == 1 && v[0] == '\001') || (!csv && !esc && n == 4 && !memcmp(v, "NULL", 4))) { sb_add(o, "null", 4); return; }
    int cut = n > 4000;
    if (cut) { n = 4000; while (n && ((unsigned char)v[n] & 0xC0) == 0x80) n--; } // não corta no meio de um caractere UTF-8
    char *t = malloc(n + 4); memcpy(t, v, n); t[n] = 0;
    if (cut) strcat(t, "…");
    sb_str(o, t); free(t);
}
static int grid_parse(const char *raw, int csv, sb *cols, sb *rows, int *trunc) { // devolve nº de linhas de dados
    size_t len = strlen(raw); int bytecap = len >= (1 << 18) - 4096, row = 0, col = 0, inq = 0, quoted = 0, esc = 0, nrows = 0;
    sb cell = {0}, rj = {0};
    for (const char *p = raw;; ) {
        int eof = !*p, eol = !eof && !inq && (*p == '\n' || (*p == '\r' && p[1] == '\n')), sep = !eof && !inq && *p == (csv ? ',' : '\t');
        if (eof || eol || sep) {
            if (eof && !cell.n && !col && !quoted) break; // fim limpo
            if (eof && bytecap) break; // última linha cortada pelo limite de saída: descarta
            const char *v = cell.p ? cell.p : "";
            if (!row) { if (col) sb_add(cols, ",", 1); sb_str(cols, v); }
            else { if (col) sb_add(&rj, ",", 1); cell_json(&rj, v, cell.n, csv, esc); }
            cell.n = 0; if (cell.p) cell.p[0] = 0; quoted = esc = 0; col++;
            if (sep) { p++; continue; }
            if (row) {
                if (nrows >= GRID_ROWS) { *trunc = 1; break; }
                sb_add(rows, nrows ? ",[" : "[", nrows ? 2 : 1); sb_add(rows, rj.p ? rj.p : "", rj.n); sb_add(rows, "]", 1); nrows++;
            }
            rj.n = 0; if (rj.p) rj.p[0] = 0; row++; col = 0;
            if (eof) break;
            p += *p == '\r' ? 2 : 1; continue;
        }
        if (csv) {
            if (inq) { if (*p == '"') { if (p[1] == '"') { sb_add(&cell, "\"", 1); p += 2; continue; } inq = 0; p++; continue; } }
            else if (*p == '"' && !cell.n && !quoted) { inq = quoted = 1; p++; continue; }
            sb_add(&cell, p, 1); p++;
        } else if (*p == '\\' && p[1]) {
            char r = p[1] == 'n' ? '\n' : p[1] == 't' ? '\t' : p[1] == '0' ? ' ' : p[1];
            sb_add(&cell, &r, 1); esc = 1; p += 2;
        } else { sb_add(&cell, p, 1); p++; }
    }
    if (bytecap) *trunc = 1;
    free(cell.p); free(rj.p);
    return nrows;
}
static int pg_tag(const char *l) { // "UPDATE 3", "INSERT 0 2", "CREATE TABLE": etiqueta de comando do psql (no CSV vem sem cabeçalho)
    static const char *w[] = {"INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE", "COMMENT", "COPY", "SET", "BEGIN", "COMMIT", "ROLLBACK", "VACUUM", "ANALYZE", "REINDEX", "REFRESH", "CALL", "DO", "LOCK", "SAVEPOINT", "RELEASE", "RESET", "CLUSTER", "SELECT", NULL};
    for (const char *s = l; *s; s++) if (!isupper((unsigned char)*s) && !isdigit((unsigned char)*s) && *s != ' ') return 0;
    for (int i = 0; w[i]; i++) { size_t k = strlen(w[i]); if (!strncmp(l, w[i], k) && (!l[k] || l[k] == ' ')) return 1; }
    return 0;
}
// monta {"columns":..,"rows":..,"truncated":..,"msg":..} a partir da saída bruta
static void grid_reply(int c, char *raw, int pg, const char *extra, long ms) {
    char msg[80] = ""; int trunc = 0;
    size_t n = strlen(raw); while (n && (raw[n-1] == '\n' || raw[n-1] == '\r')) raw[--n] = 0;
    if (pg) { char *nl = strrchr(raw, '\n'), *last = nl ? nl + 1 : raw; if (pg_tag(last)) { snprintf(msg, sizeof msg, "%s", last); if (nl) *nl = 0; else raw[0] = 0; } }
    sb cols = {0}, rows = {0}, o = {0};
    int nr = grid_parse(raw, pg, &cols, &rows, &trunc);
    sb_add(&o, "{\"columns\":[", 12); sb_add(&o, cols.p ? cols.p : "", cols.n);
    sb_add(&o, "],\"rows\":[", 10); sb_add(&o, rows.p ? rows.p : "", rows.n);
    sb_f(&o, "],\"count\":%d,\"truncated\":%d,\"ms\":%ld,\"msg\":", nr, trunc, ms); sb_str(&o, msg);
    if (extra) sb_add(&o, extra, strlen(extra));
    sb_add(&o, "}", 1);
    reply(c, 200, "application/json", o.p, o.n, NULL);
    free(cols.p); free(rows.p); free(o.p);
}
static long now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000L + t.tv_nsec / 1000000L; }
static void sql_err(int c, int rc, sb *o) { // o cliente mistura stderr no out: é a mensagem do banco
    char m[400]; snprintf(m, sizeof m, "%s", rc == -2 ? "A consulta passou do tempo limite." : o->p && o->p[0] ? o->p : "O banco não respondeu.");
    for (char *s = m; *s; s++) if (*s == '\r') *s = ' ';
    trim(m); jerr(c, 400, m);
}
static int db_get(int c, const Req *rq, const char *me, Db *out, const char *id) { // acha o banco (visível a `me`) e confere se o servidor está de pé
    pthread_mutex_lock(&gmx);
    Db *d = db_find(id); int ok = d && can(me, d->owner);
    if (ok) *out = *d;
    pthread_mutex_unlock(&gmx);
    (void)rq;
    if (!ok) { jerr(c, 404, "banco não encontrado"); return 0; }
    if (!db_up(out->engine)) { jerr(c, 503, "O servidor desse banco não está rodando."); return 0; }
    return 1;
}
static void qident(sb *o, int pg, const char *id) { // identificador entre aspas (dobra a aspa): vale para qualquer nome
    char q = pg ? '"' : '`'; sb_add(o, &q, 1);
    for (; *id; id++) { sb_add(o, id, 1); if (*id == q) sb_add(o, &q, 1); }
    sb_add(o, &q, 1);
}
static int ident_ok(const char *s) { size_t n = strlen(s); if (!n || n > 120) return 0; for (; *s; s++) if ((unsigned char)*s < 0x20 || *s == 0x7f || *s == '\\') return 0; return 1; }

// GET /api/db/view?id=&what=tables|cols|rows&s=<schema>&t=<tabela>&page=&sort=&dir=
#define PAGE_ROWS 50
void api_db_view(int c, const Req *rq, const char *me) {
    char id[40], what[8], sch[130], tab[130], pg_[12], sort[130], dir[8];
    fget(rq->query, "id", id, sizeof id); fget(rq->query, "what", what, sizeof what); fget(rq->query, "s", sch, sizeof sch); fget(rq->query, "t", tab, sizeof tab);
    fget(rq->query, "page", pg_, sizeof pg_); fget(rq->query, "sort", sort, sizeof sort); fget(rq->query, "dir", dir, sizeof dir);
    Db d; if (!db_get(c, rq, me, &d, id)) return;
    int pg = !strcmp(d.engine, "postgres"); sb q = {0}, o = {0}; long t0 = now_ms(); int rc;
    if (!strcmp(what, "tables")) {
        const char *sql = pg ? "SELECT n.nspname AS schema, c.relname AS name, CASE WHEN c.relkind IN ('v','m') THEN 'view' ELSE 'table' END AS kind, c.reltuples::bigint AS est, pg_total_relation_size(c.oid) AS bytes FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p','v','m') AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' ORDER BY 1, 2"
                              : "SELECT '' AS `schema`, TABLE_NAME AS name, IF(TABLE_TYPE = 'VIEW', 'view', 'table') AS kind, IFNULL(TABLE_ROWS, 0) AS est, IFNULL(DATA_LENGTH + INDEX_LENGTH, 0) AS bytes FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() ORDER BY 2";
        rc = db_user_run(&d, sql, 1, &o);
        if (rc) { sql_err(c, rc, &o); free(o.p); return; }
        grid_reply(c, o.p ? o.p : (char *)"", pg, NULL, now_ms() - t0); free(o.p); return;
    }
    if (!ident_ok(tab) || (sch[0] && !ident_ok(sch))) { jerr(c, 400, "tabela inválida"); return; }
    sb from = {0};
    if (pg) { qident(&from, 1, sch[0] ? sch : "public"); sb_add(&from, ".", 1); }
    qident(&from, pg, tab);
    if (!strcmp(what, "cols")) {
        if (pg) {
            char *lit = malloc(from.n * 2 + 1), *w = lit; for (const char *s = from.p; *s; s++) { if (*s == '\'') *w++ = '\''; *w++ = *s; } *w = 0; // literal 'schema.tabela'
            sb_f(&q, "SELECT a.attname AS column, format_type(a.atttypid, a.atttypmod) AS type, CASE WHEN a.attnotnull THEN 'NOT NULL' ELSE '' END AS \"null\", pg_get_expr(d.adbin, d.adrelid) AS \"default\", CASE WHEN EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = a.attrelid AND i.indisprimary AND a.attnum = ANY (i.indkey)) THEN 'PK' ELSE '' END AS key FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum WHERE a.attrelid = '%s'::regclass AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum", lit);
            free(lit);
        } else sb_f(&q, "SHOW COLUMNS FROM %s", from.p);
        rc = db_user_run(&d, q.p, 1, &o);
        free(q.p); free(from.p);
        if (rc) { sql_err(c, rc, &o); free(o.p); return; }
        grid_reply(c, o.p ? o.p : (char *)"", pg, NULL, now_ms() - t0); free(o.p); return;
    }
    // rows
    int page = atoi(pg_); if (page < 0 || page > 1000000) page = 0;
    sb_f(&q, "SELECT * FROM %s", from.p);
    if (sort[0] && ident_ok(sort)) { sb_add(&q, " ORDER BY ", 10); qident(&q, pg, sort); sb_add(&q, !strcmp(dir, "desc") ? " DESC" : " ASC", 5); }
    sb_f(&q, " LIMIT %d OFFSET %lld", PAGE_ROWS, (long long)page * PAGE_ROWS);
    rc = db_user_run(&d, q.p, 1, &o);
    if (rc) { sql_err(c, rc, &o); free(o.p); free(q.p); free(from.p); return; }
    sb cnt = {0}; long long total = -1; char *np;
    char cs[600]; snprintf(cs, sizeof cs, "SELECT count(*) FROM %.*s", (int)(from.n < 500 ? from.n : 500), from.p);
    if (!db_user_run(&d, cs, 1, &cnt) && cnt.p && (np = strchr(cnt.p, '\n'))) total = atoll(np + 1);
    char ex[80]; snprintf(ex, sizeof ex, ",\"total\":%lld,\"page\":%d,\"size\":%d", total, page, PAGE_ROWS);
    grid_reply(c, o.p ? o.p : (char *)"", pg, ex, now_ms() - t0);
    free(o.p); free(q.p); free(from.p); free(cnt.p);
}

// POST /api/db/sql  id, sql, ro=1|0  ->  resultado da consulta (um comando por vez)
void api_db_sql(int c, const Req *rq, const char *me) {
    char *f = read_body(c, rq, 3 * SQL_MAX + 400); // o SQL vem codificado em %XX: pode chegar a 3x o tamanho
    if (!f) { jerr(c, 400, "pedido inválido ou grande demais"); return; }
    char id[40], ro[4]; char *sql = malloc(SQL_MAX + 1);
    fget(f, "id", id, sizeof id); fget(f, "ro", ro, sizeof ro); fget(f, "sql", sql, SQL_MAX + 1);
    free(f);
    Db d; int ok = db_get(c, rq, me, &d, id);
    if (ok) {
        int pg = !strcmp(d.engine, "postgres"), n = sql_count(sql, pg);
        if (!pg && !native_ok(me)) jerr(c, 403, "O console do MySQL só roda para quem pode executar comandos no servidor (o cliente aceita \\! e system). Use as abas Dados e Estrutura.");
        else if (n == 0) jerr(c, 400, "Digite um comando SQL.");
        else if (n > 1) jerr(c, 400, "Execute um comando por vez.");
        else {
            sb o = {0}; long t0 = now_ms();
            int rc = db_user_run(&d, sql, strcmp(ro, "0") != 0, &o);
            char verb[24] = ""; size_t vn = 0; const char *q = sql;
            while (*q && (isspace((unsigned char)*q) || *q == '(')) q++;
            while (isalpha((unsigned char)*q) && vn + 1 < sizeof verb) verb[vn++] = toupper((unsigned char)*q++);
            verb[vn] = 0;
            au_note("%s [%s]: %s%s (%zu caracteres)", d.name, d.id, verb[0] ? verb : "?", strcmp(ro, "0") ? ", só leitura" : "", strlen(sql));
            if (rc) sql_err(c, rc, &o); else grid_reply(c, o.p ? o.p : (char *)"", pg, NULL, now_ms() - t0);
            free(o.p);
        }
    }
    free(sql);
}

void api_db_create(int c, const Req *rq, const char *me) {
    char *f = read_body(c, rq, 2048);
    if (!f) { jerr(c, 400, "pedido inválido"); return; }
    char name[64], eng[12], scope[12], sql[600], id[40];
    fget(f, "name", name, sizeof name); fget(f, "engine", eng, sizeof eng); fget(f, "scope", scope, sizeof scope);
    free(f);
    int pg = !strcmp(eng, "postgres");
    if (!pg && strcmp(eng, "mysql")) { jerr(c, 400, "Escolha PostgreSQL ou MySQL."); return; }
    trim(name); clean1(name);
    char sl[28]; slug(name, sl, sizeof sl, '_');
    if (!sl[0]) { jerr(c, 400, "Digite um nome para o banco."); return; }
    snprintf(id, sizeof id, "h_%s", sl);
    if (!(pg ? tools.pg_up : tools.my_up)) { jerr(c, 503, pg ? "PostgreSQL não está rodando no servidor (rode hosting-setup.sh)." : "MySQL/MariaDB não está rodando no servidor (rode hosting-setup.sh)."); return; }
    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXDB; i++) if (dbs[i].used && !strcmp(dbs[i].id, id)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Já existe um banco com esse nome."); return; }
    Db *d = NULL; for (int i = 0; i < MAXDB && !d; i++) if (!dbs[i].used) d = &dbs[i];
    if (!d) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Limite de bancos atingido."); return; }
    d->used = 2; // reservado enquanto cria
    pthread_mutex_unlock(&gmx);
    char pw[33]; rand_hex(pw, 16);
    sb o = {0}; int rc;
    if (pg) {
        snprintf(sql, sizeof sql, "CREATE ROLE \"%s\" LOGIN PASSWORD '%s'", id, pw);
        rc = db_sql("postgres", sql, &o);
        if (!rc) { free(o.p); o = (sb){0}; snprintf(sql, sizeof sql, "CREATE DATABASE \"%s\" OWNER \"%s\"", id, id); rc = db_sql("postgres", sql, &o); }
        if (!rc) { free(o.p); o = (sb){0}; snprintf(sql, sizeof sql, "REVOKE ALL ON DATABASE \"%s\" FROM PUBLIC", id); rc = db_sql("postgres", sql, &o); } // por padrão qualquer role conecta em qualquer banco
    } else {
        snprintf(sql, sizeof sql, "CREATE DATABASE `%s`; CREATE USER '%s'@'%%' IDENTIFIED BY '%s'; GRANT ALL ON `%s`.* TO '%s'@'%%'", id, id, pw, id, id);
        rc = db_sql("mysql", sql, &o);
    }
    if (rc) {
        char m[300]; snprintf(m, sizeof m, "O servidor de banco recusou: %.200s", o.p ? o.p : "sem resposta");
        free(o.p); pthread_mutex_lock(&gmx); d->used = 0; pthread_mutex_unlock(&gmx);
        jerr(c, 500, m); return;
    }
    free(o.p);
    pthread_mutex_lock(&gmx);
    snprintf(d->id, sizeof d->id, "%s", id); snprintf(d->name, sizeof d->name, "%s", name); snprintf(d->engine, sizeof d->engine, "%s", eng);
    snprintf(d->owner, sizeof d->owner, "%s", !strcmp(scope, "shared") ? "shared" : me); snprintf(d->user, sizeof d->user, "%s", id); snprintf(d->pw, sizeof d->pw, "%s", pw);
    d->created = time(NULL); d->used = 1; db_save(d);
    pthread_mutex_unlock(&gmx);
    au_note("%s (%s) [%s]%s", name, eng, id, !strcmp(scope, "shared") ? " compartilhado" : "");
    jok(c);
}
void api_db_delete(int c, const Req *rq, const char *me) {
    char id[40]; fget(rq->query, "id", id, sizeof id);
    pthread_mutex_lock(&gmx);
    Db *d = db_find(id), cp;
    if (!d || !can(me, d->owner)) { pthread_mutex_unlock(&gmx); jerr(c, 404, "banco não encontrado"); return; }
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used && !strcmp(apps[i].db, id)) { pthread_mutex_unlock(&gmx); jerr(c, 409, "Este banco está ligado a uma aplicação. Desligue-o dela primeiro."); return; }
    cp = *d;
    pthread_mutex_unlock(&gmx);
    char sql[300]; sb o = {0}; int pg = !strcmp(cp.engine, "postgres");
    if (db_up(cp.engine)) {
        if (pg) {
            snprintf(sql, sizeof sql, "DROP DATABASE IF EXISTS \"%s\" WITH (FORCE)", cp.id); db_sql("postgres", sql, &o);
            snprintf(sql, sizeof sql, "DROP ROLE IF EXISTS \"%s\"", cp.id); db_sql("postgres", sql, &o);
        } else { snprintf(sql, sizeof sql, "DROP DATABASE IF EXISTS `%s`; DROP USER IF EXISTS '%s'@'%%'", cp.id, cp.id); db_sql("mysql", sql, &o); }
    }
    free(o.p);
    char p[PATH_MAX]; dpath(p, sizeof p, "dbs/%s.conf", cp.id); unlink(p);
    pthread_mutex_lock(&gmx); if ((d = db_find(id))) d->used = 0; pthread_mutex_unlock(&gmx);
    au_note("%s (%s) [%s]", cp.name, cp.engine, cp.id);
    jok(c);
}
