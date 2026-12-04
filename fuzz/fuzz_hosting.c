// Fuzzer da Hospedagem (libFuzzer): parser do cabeçalho do painel, cookie de sessão, query/corpo (fget) e o proxy contador,
// que reescreve a requisição do visitante antes de mandar ao app. Além de erros de memória, confere uma propriedade de segurança:
// o cookie de sessão do painel (hl) NUNCA chega ao app, qualquer que seja a mistura de outros cookies que o navegador mande.
#include "../hosting/hosting.h" // ligado aos módulos da Hospedagem, menos o main.c (ver Makefile)

#define TOKEN "0123456789abcdef0123456789abcdef"
// confere `up` (requisição para o app): nenhuma linha Cookie: pode carregar o par hl=TOKEN
static void no_hl(const sb *up) {
    if (!up->p) return;
    const char *end = memmem(up->p, up->n, "\r\n\r\n", 4);
    if (!end) end = up->p + up->n;
    const char *l = memmem(up->p, end - up->p, "\r\n", 2); // pula a linha da requisição (não é cabeçalho)
    for (l = l ? l + 2 : end; l < end;) {
        const char *nx = memmem(l, end - l, "\r\n", 2); if (!nx) nx = end;
        if ((size_t)(nx - l) > 7 && !strncasecmp(l, "cookie:", 7)) {
            for (const char *q = l + 7; q < nx;) { // pares separados por ';', espaços em volta ignorados (como um servidor tolerante leria)
                while (q < nx && (*q == ' ' || *q == ';' || *q == '\t')) q++;
                const char *e = memchr(q, ';', nx - q); if (!e) e = nx;
                const char *eq = memchr(q, '=', e - q);
                if (eq) {
                    const char *ne = eq; while (ne > q && (ne[-1] == ' ' || ne[-1] == '\t')) ne--;
                    if (ne - q == 2 && !strncasecmp(q, "hl", 2) && memmem(eq, e - eq, TOKEN, 32)) abort();
                }
                q = e;
            }
        }
        l = nx + 2;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > 16385) return 0;
    uint8_t mode = data[0]; data++; size--;
    if (mode & 4) {
        if (memmem(data, size, TOKEN, 32)) return 0; // o token é o do cookie verdadeiro; um cookie inventado com ele não é vazamento
        // modo "navegador": os bytes viram cookies (sem ; CR LF, como o navegador manda); o hl verdadeiro entra numa posição qualquer
        char hdr[8192]; size_t n = 0; int put = 0, at = mode >> 3;
        n += snprintf(hdr, sizeof hdr, "GET / HTTP/1.1\r\nHost: x\r\nCookie: ");
        for (size_t i = 0, k = 0; i <= size && n < sizeof hdr - 200; i++) {
            if (!put && (int)k == at) { n += snprintf(hdr + n, sizeof hdr - n, "%shl=" TOKEN, k ? "; " : ""); put = 1; k++; }
            if (i == size) break;
            uint8_t ch = data[i];
            if (ch == ';' || ch == '\r' || ch == '\n' || ch == 0) { hdr[n++] = ';'; hdr[n++] = ' '; k++; }
            else hdr[n++] = ch;
        }
        if (!put) n += snprintf(hdr + n, sizeof hdr - n, "; hl=" TOKEN);
        n += snprintf(hdr + n, sizeof hdr - n, "\r\n\r\n");
        char *buf = malloc(n); memcpy(buf, hdr, n);
        char *he = memmem(buf, n, "\r\n\r\n", 4);
        Hit h = {0}; sb up = {0}; int upg = 0; struct in_addr pa = {htonl(0x7f000001)};
        if (he && !px_head(buf, he, n, pa, &h, &up, &upg)) no_hl(&up);
        free(up.p); free(buf);
        return 0;
    }
    char *buf = malloc(size + 4);
    memcpy(buf, data, size);
    size_t len = size;
    char *he = memmem(buf, len, "\r\n\r\n", 4);
    if (!he) { memcpy(buf + len, "\r\n\r\n", 4); len += 4; he = memmem(buf, len, "\r\n\r\n", 4); } // sempre a PRIMEIRA ocorrência, como o servidor
    char *copy = malloc(len); memcpy(copy, buf, len);
    // 1) painel
    Req rq = {0};
    rq.loop = mode & 1; cfg.behind_proxy = (mode & 2) != 0;
    snprintf(rq.ip, sizeof rq.ip, "%s", rq.loop ? "127.0.0.1" : "192.168.1.9");
    if (!parse_head(buf, he, len, &rq)) {
        if (strspn(rq.ip, "0123456789abcdefABCDEF:.") != strlen(rq.ip) || !rq.ip[0]) abort();
        if (!rq.loop && strcmp(rq.ip, "192.168.1.9")) abort();
        if (rq.chunked && rq.clen != -1) abort(); // corpo em pedaços nunca vira "corpo vazio"
        char tok[33], v[512];
        if (hl_tok(rq.cookie, tok) && strspn(tok, "0123456789abcdef") != 32) abort();
        fget(rq.query, "id", v, 40); fget(rq.query, "key", v, sizeof v); fget(rq.query, "n", v, 16);
        size_t n = rq.extra_len < 2047 ? rq.extra_len : 2047;
        char body[2048]; memcpy(body, rq.extra, n); body[n] = 0;
        fget(body, "name", v, 64); fget(body, "sql", v, sizeof v); fget(body, "env", v, sizeof v);
        jfind(body, "ref", v, 100); jfind(body, "message", v, 160);
        char o[700]; au_clean(o, sizeof o, body);
        for (char *q = o; *q; q++) if (*q == '\t' || *q == '\n' || *q == '\r') abort();
        valid_host(v); valid_token(v); bk_key_ok(v);
    }
    // 2) proxy contador, com a mesma entrada
    Hit h = {0}; sb up = {0}; int upg = 0; struct in_addr pa = {htonl((mode & 1) ? 0x7f000001 : 0xc0a80109)};
    char *he2 = copy + (he - buf);
    if (!px_head(copy, he2, len, pa, &h, &up, &upg)) {
        if (!(mode & 1) && strcmp(h.ip, "192.168.1.9")) abort(); // CF-Connecting-IP só vale vindo do cloudflared (loopback)
        if (up.n < 4 || memcmp(up.p + up.n - (len - (he - buf) - 4) - 4, "\r\n\r\n", 4)) abort(); // cabeçalho bem fechado antes do corpo
    }
    free(up.p); free(copy); free(buf);
    return 0;
}

#ifdef FUZZ_STANDALONE
#include "standalone.h"
#endif
