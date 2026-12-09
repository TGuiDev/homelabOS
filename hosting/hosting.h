// hosting: hospedagem de aplicações em C. GitHub -> build -> container (podman) ou processo -> Cloudflare Tunnel.
// Tipos, estado compartilhado e funções de cada módulo. Sem dependências além da libc: make (ou gcc -O2 -pthread -o hosting *.c).
//   util.c       sha256/hmac, string builder, JSON mínimo, arquivos, processos (run), sandbox Landlock, validações, log de auditoria
//   model.c      configuração, apps/bancos/domínios/buckets na memória e em disco
//   http.c       servidor do painel: parser do cabeçalho, respostas, corpo, autenticação (cookie do homelabOS e token de API)
//   api.c        rotas /api/*, aplicações, domínios, configurações, webhook do GitHub, histórico e auditoria
//   deploy.c     build (git/arquivo enviado), detecção da estrutura, processo/container do app, supervisor, poller do GitHub
//   proxy.c      proxy contador na porta pública de cada app
//   stats.c      estatísticas de visitantes (sem guardar IP) e /api/stats
//   db.c         PostgreSQL/MariaDB: criar, apagar e o explorador (SQL como o próprio usuário do banco)
//   buckets.c    pastas de arquivos com navegador e acesso por token
//   cloudflare.c túnel e DNS no Cloudflare
//   main.c       inicialização e laço de conexões
#ifndef HOSTING_H
#define HOSTING_H
#define _GNU_SOURCE
#ifndef HL_VERSION
#define HL_VERSION "dev" // o Makefile passa -DHL_VERSION com o arquivo VERSION
#endif
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* ---------- configuração ---------- */
struct Cfg {
    int port, sandbox, behind_proxy, health; // health: segundos que uma versão nova tem para responder antes da troca
    char web[PATH_MAX], data[PATH_MAX], dash[64], tunnel[48], git_base[128], cf_api[96];
    char bind[48], admin[32], native[128], cert_domain[128]; // admin: nome do administrador (token da API, domínio do cloudflared); native: quem mais pode rodar comandos no servidor
    char admin_host[128], panel_url[160]; // admin_host: endereço do túnel em que o painel da Hospedagem abre (com login próprio); panel_url: link "Voltar ao painel"
};
extern struct Cfg cfg;

/* ---------- tipos ---------- */
typedef struct { char *p; size_t n, cap; } sb;
typedef struct { const char *cwd; char **env; const char *in; int fd; sb *out; int to; const char *sandbox; } RunOpt;
#define SBS(b, s) sb_add((b), (s), strlen(s))
#define LIT(b, s) sb_add((b), (s), sizeof(s) - 1) // nunca contar o tamanho de um literal à mão
#define AUDIT_MAX (1024 * 1024)

typedef struct {
    int used;
    char id[32], name[64], owner[16], repo[96], branch[64], token[128], build[400], start[400], runtime[8], host[128], db[40], bucket[40], secret[33], volume[96], env[2048];
    char commit[41], msg[120], rt[8], last[160], upname[100];
    int nat; // 1 = pode rodar comandos nativos no servidor (a última edição foi de quem tem esse direito)
    long long rel; // versão no ar (apps/<id>/rel/<rel>, imagem hs-<id>:<rel>); 0 = app antigo, que roda de src/ e da imagem :latest
    int hold; // 1 = depois de um rollback: deploy automático (webhook e verificação) pausado até o próximo deploy manual
    int port, iport, cport, mem, autodeploy, want, expose; // port = pública (proxy), iport = onde o app de verdade escuta (127.0.0.1)
    time_t deployed;
    // execução, não persiste
    pid_t pid, pgid; time_t started, nextstart, term_at, pg_kill, dstart; int fails, restarts, deploying, stop_req, respawn;
    // troca sem downtime: a versão nova (n*) sobe ao lado, numa porta interna própria, e só vira a principal depois de responder;
    // a antiga (o*) segue atendendo o que já estava em andamento e é desligada alguns segundos depois da troca
    int cand, ndied, niport, oiport; pid_t npid, opid; long long nrel, orel; time_t nstarted, o_term, o_kill; char nrt[8], nstart[400];
} App;
typedef struct { int used; char id[40], name[64], engine[12], owner[16], user[40], pw[33]; time_t created; } Db;
typedef struct { int used; char name[128], owner[16], token[96]; int cert; } Domain;
typedef struct { int used; char id[40], name[64], owner[16], token[33]; int pub; time_t created; long long bytes, files; } Bucket; // pasta de arquivos (ver "buckets")

#define MAXAPP 64
#define MAXDB 64
#define MAXDOM 16
#define MAXBK 32

typedef struct {
    char method[8], path[512], query[2048], cookie[256], ip[48], xhr[24], sig[80], event[24], authz[160], range[64], host[128];
    int loop; // conexão veio do próprio servidor (cloudflared, proxy reverso): só então valem os cabeçalhos com o IP real
    int chunked;
    int public; // veio pela internet (túnel do Cloudflare ou outro proxy reverso): só /hook/
    int cfip; // o cloudflared local informou o IP do visitante (Cf-Connecting-Ip numa conexão de 127.x)
    int admin_tunnel; // veio pelo túnel no admin_host: vale como painel (cookie com Secure)
    long long clen;
    const char *extra; size_t extra_len;
} Req;

typedef struct { char ip[64], method[12], path[300], ua[240], ref[240], host[128], country[8]; int status, ms; long long bin, bout; } Hit;

#define KEEP_REL 3 // versões guardadas por app para o rollback (a que está no ar sempre fica)

typedef struct { char rt[8], commit[41], msg[120], start[400]; } RelMeta; // como subir uma versão guardada

struct Tools { int git, podman, cloudflared, psql, mysql, pg_up, my_up; char mybin[12]; };

/* ---------- estado compartilhado (gmx protege apps, dbs, doms, bks, hook_host, tunnel_*; ordem: gmx antes de smx) ---------- */
extern App apps[MAXAPP];
extern Db dbs[MAXDB];
extern Domain doms[MAXDOM];
extern Bucket bks[MAXBK];
extern pthread_mutex_t gmx, build_mx, acmx, aumx;
extern char hook_host[128], tunnel_id[48];
extern int tunnel_dirty, tunnel_up;
extern struct Tools tools;
extern volatile sig_atomic_t quit;
extern int nconn;
extern const char *UNPACK_PY;
extern __thread int au_code;      // último status respondido nesta thread (a auditoria só grava o que deu certo)
extern __thread char au_det[400]; // detalhe da ação, preenchido pelo handler
extern __thread char scope_bk[40]; // credencial de app (token do bucket): só vale para este bucket

/* util.c */
void sha256(const uint8_t *in, size_t n, uint8_t out[32]);
void hmac_hex(const char *key, const uint8_t *msg, size_t n, char hex[65]);
int ct_eq(const char *a, const char *b);
void b64(const char *in, char *out);
void rand_hex(char *o, int bytes);
void sb_add(sb *b, const char *s, size_t l);
void sb_f(sb *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void sb_str(sb *b, const char *s);
int jfind(const char *js, const char *key, char *out, size_t cap);
const char *jarr(const char *js, const char *key);
int jtrue(const char *js, const char *key);
void dpath(char *o, size_t c, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
void mkdirp(const char *p);
void rm_rf(const char *p);
int slurp(const char *p, char *out, size_t cap);
void spit(const char *p, const char *s);
int have(const char *bin);
int ll_abi(void);
void sandbox_enter(const char *appdir);
int run(char *const *argv, const RunOpt *o);
int capture(char *const *argv, sb *out, const char *in, int to);
void quiet(char *const *argv, int to);
void trim(char *s);
int valid_token(const char *t);
int valid_host(const char *h);
int reg_file(const char *p);
void cfq(sb *b, const char *s);
void au_clean(char *o, size_t cap, const char *s);
void audit(const char *user, const char *ip, const char *action, const char *fmt, ...) __attribute__((format(printf, 4, 5)));

/* model.c */
void cfg_load(const char *file);
int can(const char *me, const char *owner);
void clean1(char *s);
void slug(const char *in, char *out, size_t cap, char sep);
int kvs(const char *l, const char *k, char *d, size_t n);
int kvn(const char *l, const char *k, long long *v);
App *app_find(const char *id);
Db *db_find(const char *id);
void app_dir(char *o, size_t c, const char *id);
void app_save(App *a);
void app_load(const char *id);
void db_save(Db *d);
void db_load_all(void);
void dom_save(void);
void dom_load(void);
Domain *dom_for(const char *me, const char *host);
void settings_save(void);

/* db.c */
int db_run(const char *engine, const char *sql_in, const char *probe, sb *out, int to);
void api_db_view(int c, const Req *rq, const char *me);
void api_db_sql(int c, const Req *rq, const char *me);
void api_db_create(int c, const Req *rq, const char *me);
void api_db_delete(int c, const Req *rq, const char *me);

/* cloudflare.c */
int cf_api(const Domain *d, const char *method, const char *path, const char *body, sb *out);
void cf_err(const sb *o, char *err, size_t ec);
int dns_route(const Domain *d, const char *host, char *err, size_t ec);
void tunnel_write_cfg(void);

/* deploy.c */
int port_free(int p);
int pick_port(void);
int pick_iport(void);
int deploy_start(const char *id, const char *trig, long long rel);
void rel_dir(char *o, size_t c, const char *id, long long rel);
void rel_image(char *o, size_t c, const char *id, long long rel);
void rel_ctr(char *o, size_t c, const char *id, long long rel);
int rel_meta_read(const char *id, long long rel, RelMeta *m);
int rel_list(const char *id, long long *out, int max);
void rel_drop(const char *id, long long rel, int pod);
void *prober(void *arg);
void *supervisor(void *arg);
void *poller(void *arg);

/* http.c */
int send_all(int fd, const char *p, size_t n);
void au_note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void reply(int c, int code, const char *ctype, const char *body, size_t n, const char *extra);
void dash_login(int c, const Req *rq, int logout);
void jerr(int c, int code, const char *msg);
void jok(int c);
int fget(const char *q, const char *key, char *out, size_t cap);
void serve_static(int c, const Req *rq);
char *read_body(int c, const Req *rq, size_t max);
int body_to_file(int c, const Req *rq, const char *tmp);
const char *intern(const char *u, int adm);
int is_admin(const char *me);
int native_ok(const char *me);
void api_token_load(void);
int user_ok(const char *u);
int hl_tok(const char *cookie, char tok[33]);
const char *auth(const Req *rq);
int parse_head(char *buf, char *he, size_t len, Req *rq);
void *conn_thread(void *arg);

/* stats.c */
int stats_brief(const char *id, int *online, long long *vis);
void stats_record(const char *id, const Hit *h);
void stats_flush_all(void);
void *stats_thread(void *arg);
void api_stats(int c, const Req *rq, const char *me);

/* proxy.c */
int px_head(char *buf, char *he, size_t len, struct in_addr pa, Hit *h, sb *up, int *upg);
void *proxy_mgr(void *arg);

/* api.c */
void route(int c, Req *rq);

/* buckets.c */
Bucket *bk_find(const char *id);
void bk_load_all(void);
int bk_key_ok(const char *k);
void api_bk_list(int c, const Req *rq, const char *me);
void api_bk_file(int c, const Req *rq, const char *me);
void bk_public(int c, const Req *rq);
const char *bk_scoped(const char *h);
void api_bk_create(int c, const Req *rq, const char *me);
void api_bk_update(int c, const Req *rq, const char *me);
void api_bk_delete(int c, const Req *rq, const char *me);
void api_bk_upload(int c, const Req *rq, const char *me);
void api_bk_ops(int c, const Req *rq, const char *me, const char *op);

#endif
