#include "hosting.h"

/* ---------- ciclo de vida dos apps ---------- */
#define KEEP_LOGS 30 // logs de deploy guardados por app (o histórico em history.tsv não é podado)
static void hist_add(const char *id, time_t ts, const char *sha, const char *msg, const char *trig, const char *res, long secs) {
    char p[PATH_MAX], m[200]; dpath(p, sizeof p, "apps/%s/history.tsv", id);
    snprintf(m, sizeof m, "%s", msg);
    for (char *q = m; *q; q++) if (*q == '\t' || *q == '\n' || *q == '\r') *q = ' '; // uma linha, campos separados por TAB
    FILE *f = fopen(p, "a");
    if (!f) return;
    fprintf(f, "%lld\t%.7s\t%s\t%s\t%s\t%ld\n", (long long)ts, sha, trig, res, m, secs);
    fclose(f);
}
static int cmp_name(const void *a, const void *b) { return strcmp(a, b); }
// guarda uma cópia do deploy.log em deploys/<ts>.log (o deploy.log é sobrescrito a cada deploy) e poda os mais antigos
static void deploy_archive(const char *id, time_t ts) {
    char d[PATH_MAX], src[PATH_MAX + 16], dst[PATH_MAX + 40];
    dpath(d, sizeof d, "apps/%s/deploys", id); mkdirp(d);
    dpath(src, sizeof src, "apps/%s/deploy.log", id); snprintf(dst, sizeof dst, "%s/%lld.log", d, (long long)ts);
    int in = open(src, O_RDONLY | O_CLOEXEC), out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    char buf[8192]; ssize_t n;
    while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof buf)) > 0) if (write(out, buf, n) != n) break;
    if (in >= 0) close(in);
    if (out >= 0) close(out);
    DIR *dir = opendir(d); if (!dir) return;
    char (*nm)[24] = malloc(256 * 24); int k = 0; struct dirent *de;
    while ((de = readdir(dir)) && k < 256) { size_t l = strlen(de->d_name); if (l > 4 && l < 24 && !strcmp(de->d_name + l - 4, ".log")) snprintf(nm[k++], 24, "%s", de->d_name); }
    closedir(dir);
    qsort(nm, k, 24, cmp_name); // timestamps com o mesmo número de dígitos: ordem de texto = ordem de tempo
    for (int i = 0; i < k - KEEP_LOGS; i++) { char q[PATH_MAX + 40]; snprintf(q, sizeof q, "%s/%s", d, nm[i]); unlink(q); }
    free(nm);
}
int port_free(int p) { // alguém no servidor já escuta nessa porta?
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1, r;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(p), .sin_addr.s_addr = INADDR_ANY};
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    r = bind(fd, (struct sockaddr *)&a, sizeof a);
    close(fd);
    return r == 0;
}
int pick_port(void) { // chamar travado
    for (int p = 10000; p < 11000; p++) {
        int used = !port_free(p);
        for (int i = 0; i < MAXAPP; i++) if (apps[i].used && apps[i].port == p) used = 1;
        if (!used) return p;
    }
    return 0;
}
int pick_iport(void) { // porta interna do app (só o proxy chega nela); chamar travado
    for (int p = 30000; p < 31000; p++) {
        int used = !port_free(p);
        for (int i = 0; i < MAXAPP; i++) if (apps[i].used && (apps[i].port == p || apps[i].iport == p)) used = 1;
        if (!used) return p;
    }
    return 0;
}
// copia o ambiente herdado para dst sem repetir nomes que já estão lá (glibc usa o primeiro valor, mas Python/Node usam o último)
static int env_dup(char **dst, int n, const char *e) {
    size_t k = strcspn(e, "=");
    for (int i = 0; i < n; i++) if (!strncmp(dst[i], e, k) && dst[i][k] == '=') return 1;
    return 0;
}
static void app_env_list(const App *a, char **dst, int *n, int max, int podman) { // KEY=VAL do usuário + banco vinculado
    char port[24]; Db *d = a->db[0] ? db_find(a->db) : NULL;
    const char *host = podman ? "host.containers.internal" : "127.0.0.1";
    if (*n + 12 >= max) return;
    snprintf(port, sizeof port, "PORT=%d", podman ? a->cport : a->iport); dst[(*n)++] = strdup(port);
    dst[(*n)++] = strdup(podman && a->expose ? "HOST=0.0.0.0" : "HOST=127.0.0.1"); // o proxy contador é quem abre para a rede; o app só precisa do loopback
    if (d) {
        int pg = !strcmp(d->engine, "postgres");
        char t[400];
        snprintf(t, sizeof t, "DATABASE_URL=%s://%s:%s@%s:%d/%s", pg ? "postgres" : "mysql", d->user, d->pw, host, pg ? 5432 : 3306, d->user); dst[(*n)++] = strdup(t);
        snprintf(t, sizeof t, "DB_HOST=%s", host); dst[(*n)++] = strdup(t);
        snprintf(t, sizeof t, "DB_PORT=%d", pg ? 5432 : 3306); dst[(*n)++] = strdup(t);
        snprintf(t, sizeof t, "DB_USER=%s", d->user); dst[(*n)++] = strdup(t);
        snprintf(t, sizeof t, "DB_PASSWORD=%s", d->pw); dst[(*n)++] = strdup(t);
        snprintf(t, sizeof t, "DB_NAME=%s", d->user); dst[(*n)++] = strdup(t);
    }
    Bucket *bk = a->bucket[0] ? bk_find(a->bucket) : NULL;
    if (bk) { // credencial só deste bucket (não vale para o resto do painel); o app usa a API HTTP do painel
        char t[200];
        snprintf(t, sizeof t, "BUCKET_URL=http://%s:%d", host, cfg.port); dst[(*n)++] = strdup(t);
        snprintf(t, sizeof t, "BUCKET_NAME=%s", bk->id); dst[(*n)++] = strdup(t);
        snprintf(t, sizeof t, "BUCKET_TOKEN=%s", bk->token); dst[(*n)++] = strdup(t);
    }
    char *e = strdup(a->env), *sv, *l;
    for (l = strtok_r(e, "\n", &sv); l && *n < max - 1; l = strtok_r(NULL, "\n", &sv)) dst[(*n)++] = strdup(l);
    free(e);
}
// Sobe o processo do app. Só o supervisor chama (PDEATHSIG vale por thread criadora). Chamar travado.
static void app_spawn(App *a) {
    char dir[PATH_MAX], src[PATH_MAX], lp[PATH_MAX], data[PATH_MAX];
    app_dir(dir, sizeof dir, a->id);
    snprintf(src, sizeof src, "%s/src", dir); snprintf(lp, sizeof lp, "%s/run.log", dir); snprintf(data, sizeof data, "%s/data", dir);
    struct stat st;
    if (!stat(lp, &st) && st.st_size > (2 << 20)) { char o[PATH_MAX + 4]; snprintf(o, sizeof o, "%s.1", lp); rename(lp, o); }
    int lfd = open(lp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    int pod = !strcmp(a->rt, "podman");
    if (!pod && !a->start[0]) { // sem comando não há o que subir: não entra em laço, pede novo deploy (que detecta de novo)
        snprintf(a->last, sizeof a->last, "sem comando de início: faça um deploy para o servidor detectar");
        a->want = 0; app_save(a); if (lfd >= 0) close(lfd);
        return;
    }
    char *av[320], *ev[320], *own[320], *uenv[100]; // own: tudo que é strdup e precisa de free depois do fork
    int na = 0, ne = 0, no = 0, nu = 0;
    app_env_list(a, uenv, &nu, 100, pod);
    for (int i = 0; i < nu; i++) own[no++] = uenv[i];
    char t[PATH_MAX + 32], adir[PATH_MAX] = "";
    if (pod) {
        av[na++] = "podman"; av[na++] = "run"; av[na++] = "--rm";
        if (a->db[0] || a->bucket[0]) av[na++] = "--network=pasta:--map-host-loopback,169.254.1.2"; // host.containers.internal -> loopback do host (banco e painel)
        av[na++] = "--name";
        snprintf(t, sizeof t, "hs-%s", a->id); av[na++] = own[no++] = strdup(t);
        av[na++] = "--security-opt"; av[na++] = "no-new-privileges"; av[na++] = "--cap-drop=NET_RAW"; av[na++] = "--pids-limit=1024"; av[na++] = "--memory";
        snprintf(t, sizeof t, "%dm", a->mem); av[na++] = own[no++] = strdup(t);
        av[na++] = "-p";
        snprintf(t, sizeof t, "127.0.0.1:%d:%d", a->iport, a->cport); av[na++] = own[no++] = strdup(t);
        for (int i = 0; i < nu; i++) { // só o NOME no argv (qualquer usuário do servidor lê o argv em /proc); o valor segue pelo ambiente do podman, que só o dono lê
            size_t kn = strcspn(uenv[i], "=");
            av[na++] = "-e"; av[na++] = own[no++] = strndup(uenv[i], kn);
            ev[ne++] = uenv[i];
        }
        if (a->volume[0]) { snprintf(t, sizeof t, "hs-%s-data:%s", a->id, a->volume); av[na++] = "-v"; av[na++] = own[no++] = strdup(t); }
        snprintf(t, sizeof t, "localhost/hs-%s:latest", a->id); av[na++] = own[no++] = strdup(t);
    } else {
        mkdir(data, 0755);
        av[na++] = "sh"; av[na++] = "-c"; av[na++] = a->start;
        snprintf(t, sizeof t, "DATA_DIR=%s", data); ev[ne++] = own[no++] = strdup(t);
        if (cfg.sandbox && realpath(dir, adir)) { // HOME próprio (o home real fica fora do alcance do sandbox)
            char hd[PATH_MAX + 8]; snprintf(hd, sizeof hd, "%s/home", adir); mkdir(hd, 0700);
            snprintf(t, sizeof t, "HOME=%s", hd); ev[ne++] = own[no++] = strdup(t);
        }
        for (int i = 0; i < nu; i++) ev[ne++] = uenv[i]; // antes do environ: o primeiro valor vence
    }
    av[na] = NULL;
    for (char **e = environ; *e && ne < 300; e++) if (!env_dup(ev, ne, *e)) ev[ne++] = *e;
    ev[ne] = NULL;
    pid_t pid = fork();
    if (pid == 0) {
        setsid(); prctl(PR_SET_PDEATHSIG, SIGTERM);
        int nul = open("/dev/null", O_RDONLY);
        dup2(nul, 0); dup2(lfd >= 0 ? lfd : nul, 1); dup2(lfd >= 0 ? lfd : nul, 2);
        if (!pod && chdir(src)) _exit(126);
        if (!pod && adir[0]) sandbox_enter(adir);
        execvpe(av[0], av, ev);
        _exit(127);
    }
    if (lfd >= 0) close(lfd);
    for (int i = 0; i < no; i++) free(own[i]);
    a->pid = pid > 0 ? pid : 0; a->started = time(NULL); a->term_at = 0;
    if (pid < 0) a->nextstart = time(NULL) + 5;
}

static void *deploy_thread(void *arg);
typedef struct { char id[32]; char trig[12]; } DeployJob;
int deploy_start(const char *id, const char *trig) { // chamar travado
    App *a = app_find(id);
    if (!a || a->deploying) return -1;
    a->deploying = 1; a->dstart = time(NULL);
    DeployJob *j = malloc(sizeof *j);
    snprintf(j->id, sizeof j->id, "%s", id); snprintf(j->trig, sizeof j->trig, "%s", trig);
    pthread_t t;
    pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &at, deploy_thread, j)) { a->deploying = 0; free(j); return -1; }
    return 0;
}

static void logf_(int fd, const char *fmt, ...) {
    char t[1024]; va_list a; va_start(a, fmt); int n = vsnprintf(t, sizeof t, fmt, a); va_end(a);
    if (fd >= 0 && write(fd, t, n < (int)sizeof t ? n : (int)sizeof t - 1) < 0) {}
}

/* ---------- projetos enviados por arquivo: extrair e entender a estrutura ---------- */
static int fexists(const char *dir, const char *f) { char p[PATH_MAX + 80]; snprintf(p, sizeof p, "%s/%s", dir, f); return !access(p, F_OK); }
// Extração (zip ou tar.gz) com limites e sem links: recusa caminhos absolutos ou que saem da pasta, passa de 50 mil arquivos ou de 2 GB
// descompactados (zip bomb), ignora links simbólicos, físicos, dispositivos e FIFOs, e devolve o bit de execução (sem setuid/setgid).
const char *UNPACK_PY =
"import sys,os,zipfile,tarfile\n"
"up,dst,kind=sys.argv[1:4]\n"
"MAXN,MAXB=50000,2<<30\n"
"root=os.path.realpath(dst)\n"
"def bad(n):\n"
" p=os.path.realpath(os.path.join(root,n))\n"
" return not(p==root or p.startswith(root+os.sep))\n"
"def die(m): sys.exit('ERRO: '+m)\n"
"if kind=='zip':\n"
" z=zipfile.ZipFile(up); inf=z.infolist()\n"
" if len(inf)>MAXN or sum(i.file_size for i in inf)>MAXB: die('arquivo grande demais depois de extraído')\n"
" for i in inf:\n"
"  if bad(i.filename): die('caminho inválido no arquivo: '+i.filename)\n"
" z.extractall(dst)\n"
" for i in inf:\n"
"  m=(i.external_attr>>16)&0o777; p=os.path.join(dst,i.filename)\n"
"  if m and not i.is_dir() and os.path.isfile(p) and not os.path.islink(p): os.chmod(p,m|0o600)\n"
" print(len(inf),'arquivos extraídos')\n"
"else:\n"
" t=tarfile.open(up,'r:gz'); ms=t.getmembers()\n"
" if len(ms)>MAXN or sum(m.size for m in ms if m.isfile())>MAXB: die('arquivo grande demais depois de extraído')\n"
" keep=[m for m in ms if m.isfile() or m.isdir()]\n"
" for m in keep:\n"
"  if bad(m.name): die('caminho inválido no arquivo: '+m.name)\n"
"  m.mode&=0o777; m.uid=m.gid=0; m.uname=m.gname=''\n"
" try: t.extractall(dst,members=keep,filter='data')\n"
" except TypeError: t.extractall(dst,members=keep)\n"
" print(len(keep),'arquivos extraídos;',len(ms)-len(keep),'links/dispositivos ignorados')\n";
static int unpack(const char *dir, const char *src, int fd, char *res, size_t rc) {
    char up[PATH_MAX + 16]; unsigned char m[4] = {0};
    snprintf(up, sizeof up, "%s/upload.bin", dir);
    FILE *f = fopen(up, "rb");
    if (!f) { snprintf(res, rc, "nenhum arquivo foi enviado ainda: envie o zip pelo painel"); return -1; }
    if (fread(m, 1, 4, f) < 2) m[0] = 0;
    fclose(f);
    rm_rf(src); mkdir(src, 0755);
    RunOpt o = {.fd = fd, .to = 900};
    int r;
    const char *kind = m[0] == 'P' && m[1] == 'K' ? "zip" : m[0] == 0x1f && m[1] == 0x8b ? "tar" : NULL;
    if (!kind) { snprintf(res, rc, "formato não suportado: envie um .zip ou .tar.gz"); return -1; }
    char *av[] = {"python3", "-I", "-c", (char *)UNPACK_PY, up, (char *)src, (char *)kind, NULL};
    r = run(av, &o);
    if (r) { snprintf(res, rc, "não consegui extrair o arquivo (corrompido, grande demais ou com caminhos inválidos; veja o log)"); return -1; }
    char junk[PATH_MAX + 20]; snprintf(junk, sizeof junk, "%s/__MACOSX", src); rm_rf(junk);
    // zip que traz uma pasta única por fora (projeto/...): sobe o conteúdo um nível
    DIR *d = opendir(src); int n = 0; char only[256] = "";
    for (struct dirent *de; d && (de = readdir(d));) { if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") || !strcmp(de->d_name, ".DS_Store")) continue; n++; snprintf(only, sizeof only, "%s", de->d_name); }
    if (d) closedir(d);
    char sub_[PATH_MAX + 300]; struct stat st;
    snprintf(sub_, sizeof sub_, "%s/%s", src, only);
    if (n == 1 && !stat(sub_, &st) && S_ISDIR(st.st_mode)) {
        char tmp[PATH_MAX + 20]; snprintf(tmp, sizeof tmp, "%s/.hs-flatten", src);
        if (!rename(sub_, tmp)) {
            DIR *d2 = opendir(tmp);
            for (struct dirent *de; d2 && (de = readdir(d2));) {
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                char from[PATH_MAX + 300], to[PATH_MAX + 300]; snprintf(from, sizeof from, "%s/%s", tmp, de->d_name); snprintf(to, sizeof to, "%s/%s", src, de->d_name);
                if (rename(from, to)) {}
            }
            if (d2) closedir(d2);
            rmdir(tmp);
            logf_(fd, "==> o arquivo tinha a pasta \"%s\" por fora; usando o conteúdo dela\n", only);
        }
    }
    return 0;
}
// descobre como construir e iniciar quando o usuário não informou (marcadores do projeto; heurística simples)
static int detect(const char *src, App *A, int fd, char *res, size_t rc) {
    char pj[8192] = "", p[PATH_MAX + 40];
    if (fexists(src, "package.json")) {
        snprintf(p, sizeof p, "%s/package.json", src); slurp(p, pj, sizeof pj);
        if (!have("npm")) { snprintf(res, rc, "projeto Node detectado, mas node/npm não estão instalados no servidor (use um Dockerfile ou instale o node)"); return -1; }
        int hb = strstr(pj, "\"build\"") != NULL, hs = strstr(pj, "\"start\"") != NULL; // ponytail: não lê o JSON, só procura a chave
        if (!A->build[0]) snprintf(A->build, sizeof A->build, "%s%s", fexists(src, "package-lock.json") ? "npm ci" : "npm install", hb ? " && npm run build" : "");
        snprintf(A->start, sizeof A->start, "%s", hs ? "npm start" : fexists(src, "server.js") ? "node server.js" : fexists(src, "index.js") ? "node index.js" : fexists(src, "app.js") ? "node app.js" : "");
        if (!A->start[0]) { snprintf(res, rc, "projeto Node sem script \"start\" nem server.js/index.js/app.js: informe o comando de início"); return -1; }
        logf_(fd, "==> estrutura detectada: Node.js\n");
    } else if (fexists(src, "requirements.txt") || fexists(src, "manage.py") || fexists(src, "app.py") || fexists(src, "main.py")) {
        int req = fexists(src, "requirements.txt");
        const char *py = req ? ".venv/bin/python" : "python3";
        if (req && !A->build[0]) snprintf(A->build, sizeof A->build, "python3 -m venv .venv && .venv/bin/pip install -r requirements.txt");
        if (fexists(src, "manage.py")) snprintf(A->start, sizeof A->start, "%s manage.py runserver 0.0.0.0:$PORT", py);
        else { const char *f = fexists(src, "app.py") ? "app.py" : fexists(src, "main.py") ? "main.py" : fexists(src, "server.py") ? "server.py" : NULL;
               if (!f) { snprintf(res, rc, "projeto Python sem app.py, main.py, server.py ou manage.py: informe o comando de início"); return -1; }
               snprintf(A->start, sizeof A->start, "%s %s", py, f); }
        logf_(fd, "==> estrutura detectada: Python%s\n", req ? " (com venv e requirements.txt)" : "");
    } else if (fexists(src, "go.mod")) {
        if (!have("go")) { snprintf(res, rc, "projeto Go detectado, mas o go não está instalado no servidor (use um Dockerfile)"); return -1; }
        if (!A->build[0]) snprintf(A->build, sizeof A->build, "go build -o app .");
        snprintf(A->start, sizeof A->start, "./app");
        logf_(fd, "==> estrutura detectada: Go\n");
    } else {
        const char *dirs[] = {"dist", "build", "public", "."};
        for (int i = 0; i < 4; i++) {
            char d[PATH_MAX + 20]; snprintf(d, sizeof d, "%s/%s", src, dirs[i]);
            if (fexists(d, "index.html")) {
                snprintf(A->start, sizeof A->start, "python3 -m http.server \"$PORT\" --bind \"$HOST\" -d %s", dirs[i]);
                logf_(fd, "==> estrutura detectada: site estático (%s/index.html)\n", dirs[i]);
                return 0;
            }
        }
        snprintf(res, rc, "não reconheci a estrutura (sem Dockerfile, package.json, requirements.txt, go.mod ou index.html): informe os comandos em Execução avançada");
        return -1;
    }
    logf_(fd, "==> build: %s\n==> início: %s\n", A->build[0] ? A->build : "(nenhum)", A->start);
    return 0;
}

static void *deploy_thread(void *arg) {
    DeployJob *j = arg;
    pthread_mutex_lock(&build_mx); // um build por vez: o servidor tem 4 núcleos
    pthread_mutex_lock(&gmx);
    App *ap = app_find(j->id), A;
    if (!ap) { pthread_mutex_unlock(&gmx); pthread_mutex_unlock(&build_mx); free(j); return NULL; }
    A = *ap;
    pthread_mutex_unlock(&gmx);

    char dir[PATH_MAX], src[PATH_MAX], lp[PATH_MAX], res[200] = "", sha[64] = "", msg[200] = "", rt[8];
    int detected = 0;
    time_t t0 = time(NULL), te = 0; // te: fim do deploy (chave do histórico e do log arquivado)
    app_dir(dir, sizeof dir, A.id); mkdirp(dir);
    snprintf(src, sizeof src, "%s/src", dir); snprintf(lp, sizeof lp, "%s/deploy.log", dir);
    int fd = open(lp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    if (A.repo[0]) logf_(fd, "==> Deploy de %s (%s) a partir de %s@%s\n", A.name, j->trig, A.repo, A.branch);
    else logf_(fd, "==> Deploy de %s (%s) a partir do arquivo enviado\n", A.name, j->trig);

    // ambiente do git: o token vai por cabeçalho, nunca na URL
    char *genv[200]; int ng = 0;
    genv[ng++] = "GIT_TERMINAL_PROMPT=0";
    char hv[400] = "";
    if (A.token[0]) {
        char cred[200], enc[300]; snprintf(cred, sizeof cred, "x-access-token:%s", A.token); b64(cred, enc);
        snprintf(hv, sizeof hv, "GIT_CONFIG_VALUE_0=Authorization: Basic %s", enc);
        genv[ng++] = "GIT_CONFIG_COUNT=1"; genv[ng++] = "GIT_CONFIG_KEY_0=http.extraHeader"; genv[ng++] = hv;
    }
    for (char **e = environ; *e && ng < 195; e++) genv[ng++] = *e;
    genv[ng] = NULL;
    RunOpt go = {.cwd = NULL, .env = genv, .fd = fd, .to = 600};
    char url[300]; snprintf(url, sizeof url, "%s%s.git", cfg.git_base, A.repo);

    int rc;
    if (!A.repo[0]) { // projeto enviado por arquivo: extrai o upload e segue como qualquer outro
        if (unpack(dir, src, fd, res, sizeof res)) goto fail;
        struct stat us; char up[PATH_MAX + 16]; snprintf(up, sizeof up, "%s/upload.bin", dir);
        if (!stat(up, &us)) snprintf(sha, sizeof sha, "%016llx%016llx", (long long)us.st_size, (long long)us.st_mtime);
        snprintf(msg, sizeof msg, "Envio: %.100s", A.upname[0] ? A.upname : "arquivo");
        logf_(fd, "==> %s\n", msg);
    } else {
    struct stat st; char gd[PATH_MAX + 8]; snprintf(gd, sizeof gd, "%s/.git", src);
    if (!stat(gd, &st)) {
        logf_(fd, "==> git fetch\n");
        char *f1[] = {"git", "-C", src, "fetch", "--depth", "1", "origin", A.branch, NULL};
        rc = run(f1, &go);
        if (!rc) { char *f2[] = {"git", "-C", src, "reset", "--hard", "FETCH_HEAD", NULL}; rc = run(f2, &go); }
    } else {
        rm_rf(src);
        logf_(fd, "==> git clone\n");
        char *c1[] = {"git", "clone", "--depth", "1", "--branch", A.branch, url, src, NULL};
        rc = run(c1, &go);
    }
    if (rc) { snprintf(res, sizeof res, "falhou ao buscar o código no GitHub (confira repositório, branch e token)"); goto fail; }
    { sb o = {0}; char *r1[] = {"git", "-C", src, "rev-parse", "HEAD", NULL}; capture(r1, &o, NULL, 20); if (o.p) { snprintf(sha, sizeof sha, "%.40s", o.p); trim(sha); } free(o.p);
      o = (sb){0}; char *r2[] = {"git", "-C", src, "log", "-1", "--pretty=%s", NULL}; capture(r2, &o, NULL, 20); if (o.p) { snprintf(msg, sizeof msg, "%.119s", o.p); trim(msg); } free(o.p); }
    logf_(fd, "==> commit %.7s %s\n", sha, msg);
    }

    // runtime: auto escolhe container se o repositório tem Dockerfile
    char df[PATH_MAX + 20]; snprintf(df, sizeof df, "%s/Dockerfile", src);
    int has_df = reg_file(df); // link simbólico não vale: um Dockerfile -> /algum/arquivo do servidor vazaria o conteúdo no log do build
    if (!has_df) { snprintf(df, sizeof df, "%s/Containerfile", src); has_df = reg_file(df); }
    snprintf(rt, sizeof rt, "%s", !strcmp(A.runtime, "auto") ? (has_df ? "podman" : "native") : A.runtime);
    logf_(fd, "==> runtime: %s\n", rt);
    if (!strcmp(rt, "native") && !A.nat) { snprintf(res, sizeof res, "seu usuário só pode usar containers: coloque um Dockerfile na raiz do projeto"); goto fail; }

    // ambiente do build: variáveis do app também valem aqui
    char *uenv[100]; int nu = 0, ne = 0; char *benv[200];
    pthread_mutex_lock(&gmx); app_env_list(&A, uenv, &nu, 100, 0); pthread_mutex_unlock(&gmx);
    for (int i = 0; i < nu; i++) benv[ne++] = uenv[i];
    char badir[PATH_MAX] = "", hbuf[PATH_MAX + 16];
    if (cfg.sandbox && realpath(dir, badir)) { // build também no sandbox, com HOME próprio (npm/pip/go gravam cache em $HOME)
        char hd[PATH_MAX + 8]; snprintf(hd, sizeof hd, "%s/home", badir); mkdir(hd, 0700);
        snprintf(hbuf, sizeof hbuf, "HOME=%s", hd); benv[ne++] = hbuf;
    }
    for (char **e = environ; *e && ne < 195; e++) if (!env_dup(benv, ne, *e)) benv[ne++] = *e;
    benv[ne] = NULL;

    if (!strcmp(rt, "podman")) {
        if (!tools.podman) { snprintf(res, sizeof res, "podman não está instalado no servidor (rode hosting-setup.sh)"); goto fail_free; }
        if (!has_df) { snprintf(res, sizeof res, "runtime podman pede um Dockerfile na raiz do repositório"); goto fail_free; }
        logf_(fd, "==> podman build\n");
        { char *pr[] = {"podman", "image", "prune", "-f", NULL}; quiet(pr, 60); } // imagens sem tag e sem uso dos builds anteriores
        char tag[80]; snprintf(tag, sizeof tag, "localhost/hs-%s:latest", A.id);
        RunOpt bo = {.cwd = src, .fd = fd, .to = 1800};
        char *pb[] = {"podman", "build", "-t", tag, "-f", df, src, NULL};
        rc = run(pb, &bo);
    } else {
        if (!A.start[0]) { if (detect(src, &A, fd, res, sizeof res)) goto fail_free; detected = 1; }
        rc = 0;
        if (A.build[0]) {
            logf_(fd, "==> %s\n", A.build);
            RunOpt bo = {.cwd = src, .env = benv, .fd = fd, .to = 1800, .sandbox = badir[0] ? badir : NULL};
            char *sh[] = {"sh", "-c", A.build, NULL};
            rc = run(sh, &bo);
        }
    }
    for (int i = 0; i < nu; i++) free(uenv[i]);
    if (rc) { snprintf(res, sizeof res, "o build falhou (código %d); veja o log", rc); goto fail; }

    logf_(fd, "==> pronto em %lds\n", (long)(time(NULL) - t0));
    pthread_mutex_lock(&gmx);
    if ((ap = app_find(j->id))) {
        snprintf(ap->commit, sizeof ap->commit, "%s", sha); snprintf(ap->msg, sizeof ap->msg, "%s", msg); snprintf(ap->rt, sizeof ap->rt, "%s", rt);
        snprintf(ap->last, sizeof ap->last, "ok"); ap->deployed = time(NULL);
        if (detected) { snprintf(ap->build, sizeof ap->build, "%s", A.build); snprintf(ap->start, sizeof ap->start, "%s", A.start); }
        ap->want = 1; ap->respawn = 1; ap->fails = 0; ap->deploying = 0; // detectado fica salvo: o supervisor usa e o painel mostra
        if (ap->pid > 0) { kill(-ap->pid, SIGTERM); ap->term_at = time(NULL); } else ap->nextstart = 0;
        app_save(ap);
    }
    pthread_mutex_unlock(&gmx);
    te = time(NULL); hist_add(j->id, te, sha, msg, j->trig, "ok", (long)(te - t0));
    goto end;
fail_free:
    for (int i = 0; i < nu; i++) free(uenv[i]);
fail:
    logf_(fd, "==> ERRO: %s\n", res);
    pthread_mutex_lock(&gmx);
    if ((ap = app_find(j->id))) { snprintf(ap->last, sizeof ap->last, "%s", res); ap->deploying = 0; app_save(ap); }
    pthread_mutex_unlock(&gmx);
    te = time(NULL); hist_add(j->id, te, sha[0] ? sha : "-", msg[0] ? msg : "-", j->trig, "erro", (long)(te - t0));
end:
    if (fd >= 0) close(fd);
    if (te) deploy_archive(j->id, te);
    pthread_mutex_unlock(&build_mx);
    free(j);
    return NULL;
}

static void probe_tools(void) {
    int pg = 0, my = 0;
    sb o = {0};
    int ps = have("psql"), ms = have("mariadb") || have("mysql");
    if (ps) pg = db_run("postgres", NULL, "select 1", &o, 5) == 0;
    free(o.p); o = (sb){0};
    const char *mb = have("mariadb") ? "mariadb" : "mysql";
    snprintf(tools.mybin, sizeof tools.mybin, "%s", mb); // db_run usa tools.mybin
    if (ms) my = db_run("mysql", NULL, "select 1", &o, 5) == 0;
    free(o.p);
    pthread_mutex_lock(&gmx);
    tools.git = have("git"); tools.podman = have("podman"); tools.cloudflared = have("cloudflared");
    tools.psql = ps; tools.mysql = ms; tools.pg_up = pg; tools.my_up = my; snprintf(tools.mybin, sizeof tools.mybin, "%s", mb);
    pthread_mutex_unlock(&gmx);
}

// sondas lentas (servidores de banco) numa thread própria: um banco travado não pode atrasar o start dos apps
void *prober(void *arg) {
    (void)arg;
    while (!quit) { probe_tools(); for (int i = 0; i < 20 && !quit; i++) sleep(1); }
    return NULL;
}

// supervisor: reaper, reinício com backoff, escalada TERM->KILL, túnel
void *supervisor(void *arg) {
    (void)arg;
    pid_t tpid = 0; time_t tnext = 0;
    while (!quit) {
        nanosleep(&(struct timespec){0, 500000000}, NULL);
        time_t now = time(NULL);
        pthread_mutex_lock(&gmx);
        for (int i = 0; i < MAXAPP; i++) {
            App *a = &apps[i];
            if (!a->used) continue;
            int st;
            if (a->pid > 0 && waitpid(a->pid, &st, WNOHANG) == a->pid) {
                // o líder (sh) morreu mas pode ter deixado filhos no grupo: encerra antes de religar, senão seguram a porta
                if (kill(-a->pid, 0) == 0) { kill(-a->pid, SIGTERM); a->pgid = a->pid; a->pg_kill = now + 10; }
                a->pid = 0;
                if (a->want && !a->respawn) {
                    a->fails = now - a->started > 60 ? 1 : a->fails + 1;
                    a->nextstart = now + (a->fails > 5 ? 30 : 1 << a->fails);
                    a->restarts++;
                }
                if (!a->want && !strcmp(a->rt, "podman")) { char n[48]; snprintf(n, sizeof n, "hs-%s", a->id); char *av[] = {"podman", "rm", "-f", n, NULL}; quiet(av, 20); }
            }
            if (a->pgid) { if (kill(-a->pgid, 0)) a->pgid = 0; else if (now >= a->pg_kill) kill(-a->pgid, SIGKILL); }
            if (a->pid > 0 && a->stop_req) { kill(-a->pid, SIGTERM); a->term_at = now; a->stop_req = 0; a->want = 0; app_save(a); }
            if (a->pid > 0 && a->term_at && now - a->term_at > 12) { kill(-a->pid, SIGKILL); a->term_at = 0; }
            if (a->pid == 0 && a->stop_req) { a->stop_req = 0; a->want = 0; app_save(a); }
            if (a->pid == 0 && !a->pgid && a->want && a->commit[0] && now >= a->nextstart) {
                if (!strcmp(a->rt, "podman")) { // sobra de uma execução anterior com o mesmo nome
                    char n[48]; snprintf(n, sizeof n, "hs-%s", a->id); char *av[] = {"podman", "rm", "-f", n, NULL};
                    pthread_mutex_unlock(&gmx); quiet(av, 20); pthread_mutex_lock(&gmx);
                    if (!a->used) continue;
                }
                a->respawn = 0; app_spawn(a);
            }
        }
        // túnel: sobe com ingress dos apps que têm domínio; reinicia quando a lista muda
        int want_tunnel = 0;
        for (int i = 0; i < MAXAPP; i++) if (apps[i].used && apps[i].host[0]) want_tunnel = 1;
        if (hook_host[0]) want_tunnel = 1;
        if (tpid > 0 && waitpid(tpid, NULL, WNOHANG) == tpid) { tpid = 0; tnext = now + 5; }
        if (tpid > 0 && (tunnel_dirty || !want_tunnel)) { kill(-tpid, SIGTERM); nanosleep(&(struct timespec){1, 0}, NULL); if (waitpid(tpid, NULL, WNOHANG) != tpid) { kill(-tpid, SIGKILL); waitpid(tpid, NULL, 0); } tpid = 0; tnext = 0; }
        if (!tpid && want_tunnel && tunnel_id[0] && now >= tnext) {
            tunnel_write_cfg(); tunnel_dirty = 0;
            char cfgp[PATH_MAX], lp[PATH_MAX]; dpath(cfgp, sizeof cfgp, "tunnel.yml"); dpath(lp, sizeof lp, "tunnel.log");
            int lfd = open(lp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
            pid_t p = fork();
            if (p == 0) {
                setsid(); prctl(PR_SET_PDEATHSIG, SIGTERM);
                int nul = open("/dev/null", O_RDONLY); dup2(nul, 0); dup2(lfd >= 0 ? lfd : nul, 1); dup2(lfd >= 0 ? lfd : nul, 2);
                execlp("cloudflared", "cloudflared", "tunnel", "--no-autoupdate", "--config", cfgp, "run", (char *)NULL);
                _exit(127);
            }
            if (lfd >= 0) close(lfd);
            tpid = p > 0 ? p : 0;
        } else if (!want_tunnel) tunnel_dirty = 0;
        tunnel_up = tpid > 0;
        pthread_mutex_unlock(&gmx);
    }
    // desligando: SIGTERM nos grupos dos apps e do túnel, espera de verdade (até 10 s), SIGKILL no que sobrar, e só então sai.
    // O main não decide a saída: um segundo sinal não pode matar o processo antes de os apps caírem.
    pid_t grp[2 * MAXAPP + 1]; int ng = 0;
    pthread_mutex_lock(&gmx);
    for (int i = 0; i < MAXAPP; i++) if (apps[i].used) {
        if (apps[i].pid > 0) grp[ng++] = apps[i].pid;
        if (apps[i].pgid) grp[ng++] = apps[i].pgid;
    }
    if (tpid > 0) grp[ng++] = tpid;
    for (int i = 0; i < ng; i++) kill(-grp[i], SIGTERM);
    pthread_mutex_unlock(&gmx);
    for (int t = 0; t < 100; t++) {
        while (waitpid(-1, NULL, WNOHANG) > 0); // reapa os líderes para o grupo poder sumir
        int alive = 0;
        for (int i = 0; i < ng; i++) if (kill(-grp[i], 0) == 0) alive = 1;
        if (!alive) break;
        nanosleep(&(struct timespec){0, 100000000}, NULL);
    }
    for (int i = 0; i < ng; i++) kill(-grp[i], SIGKILL);
    stats_flush_all();
    exit(0);
}

// poller: sem webhook acessível, olha o GitHub a cada 2 min (git ls-remote) e faz deploy do que mudou
void *poller(void *arg) {
    (void)arg;
    while (!quit) {
        for (int s = 0; s < 120 && !quit; s++) sleep(1);
        char ids[MAXAPP][32], br[MAXAPP][64], rp[MAXAPP][96], tk[MAXAPP][128], cm[MAXAPP][41]; int n = 0;
        pthread_mutex_lock(&gmx);
        for (int i = 0; i < MAXAPP; i++) if (apps[i].used && apps[i].repo[0] && apps[i].autodeploy && apps[i].commit[0] && !apps[i].deploying) {
            snprintf(ids[n], 32, "%s", apps[i].id); snprintf(br[n], 64, "%s", apps[i].branch); snprintf(rp[n], 96, "%s", apps[i].repo);
            snprintf(tk[n], 128, "%s", apps[i].token); snprintf(cm[n], 41, "%s", apps[i].commit); n++;
        }
        pthread_mutex_unlock(&gmx);
        for (int i = 0; i < n; i++) {
            char url[300], hv[400] = "", *env[200]; int ne = 0;
            snprintf(url, sizeof url, "%s%s.git", cfg.git_base, rp[i]);
            env[ne++] = "GIT_TERMINAL_PROMPT=0";
            if (tk[i][0]) { char c[200], e[300]; snprintf(c, sizeof c, "x-access-token:%s", tk[i]); b64(c, e); snprintf(hv, sizeof hv, "GIT_CONFIG_VALUE_0=Authorization: Basic %s", e); env[ne++] = "GIT_CONFIG_COUNT=1"; env[ne++] = "GIT_CONFIG_KEY_0=http.extraHeader"; env[ne++] = hv; }
            for (char **e = environ; *e && ne < 195; e++) env[ne++] = *e;
            env[ne] = NULL;
            sb o = {0}; char ref[100]; snprintf(ref, sizeof ref, "refs/heads/%s", br[i]);
            char *av[] = {"git", "ls-remote", url, ref, NULL};
            RunOpt ro = {.fd = -1, .out = &o, .env = env, .to = 30};
            int rc = run(av, &ro);
            if (!rc && o.p && strlen(o.p) >= 40 && strncmp(o.p, cm[i], 40) && isxdigit((unsigned char)o.p[0])) {
                pthread_mutex_lock(&gmx); int dr = deploy_start(ids[i], "poll"); pthread_mutex_unlock(&gmx);
                if (!dr) audit("github", "-", "deploy", "[%s] commit novo %.12s em %s (verificação periódica)", ids[i], o.p, br[i]);
            }
            free(o.p);
        }
    }
    return NULL;
}
