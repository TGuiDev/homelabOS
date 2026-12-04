// Fuzzer do homelabOS (libFuzzer): parser do cabeçalho HTTP e o que lê dados do cliente depois dele
// (cookie de sessão, query string, JSON do corpo, código TOTP, limpeza do log de auditoria, filtro de atalhos).
// Build: make fuzz   |   Rodar: make fuzz-run   |   Ver fuzz/README.md
#define HOMELABOS_NO_MAIN
#include "../homelabos/server.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > 16385) return 0;
    uint8_t mode = data[0]; data++; size--;
    cfg.trust_proxy = mode & 2;
    // buffer do tamanho exato da entrada (como o servidor, que não termina o cabeçalho com NUL): o ASan pega leitura além do fim
    char *buf = malloc(size + 4);
    memcpy(buf, data, size);
    size_t len = size;
    char *he = memmem(buf, len, "\r\n\r\n", 4);
    // o servidor só interpreta depois de achar o fim, e sempre a PRIMEIRA ocorrência (parse_head depende disso)
    if (!he) { memcpy(buf + len, "\r\n\r\n", 4); len += 4; he = memmem(buf, len, "\r\n\r\n", 4); }
    Req rq = {0};
    snprintf(rq.ip, sizeof rq.ip, "%s", (mode & 1) ? "127.0.0.1" : "192.168.1.9");
    if (!parse_head(buf, he, len, &rq, mode & 1)) {
        // invariantes do que sai do parser
        if (strnlen(rq.method, sizeof rq.method) >= sizeof rq.method || strnlen(rq.path, sizeof rq.path) >= sizeof rq.path) abort();
        if (strspn(rq.ip, "0123456789abcdefABCDEF:.") != strlen(rq.ip) || !rq.ip[0]) abort(); // só endereço vira IP (vai para o log)
        if (!(mode & 1) && strcmp(rq.ip, "192.168.1.9")) abort();                            // fora do loopback ninguém troca o IP
        if (!(mode & 1) && rq.https) abort();
        char tok[33], out[PATH_MAX], v[256], o[700];
        if (cookie_tok(&rq, tok) && strspn(tok, "0123456789abcdef") != 32) abort();
        qget(rq.query, "path", out, sizeof out); qget(rq.query, "name", v, sizeof v); qget(rq.query, "n", v, 16);
        size_t n = rq.extra_len < 767 ? rq.extra_len : 767;
        char body[768]; memcpy(body, rq.extra, n); body[n] = 0;
        jstr(body, "user", v, 48); jstr(body, "password", v, sizeof v); jstr(body, "otp", v, 16); jstr(body, "code", v, 16);
        uint8_t key[64]; int kl = b32_dec(body, key, sizeof key);
        if (kl > 0) totp_match(key, kl, v, 1000, -1);
        char b32[160]; if (kl > 0 && kl <= 64) { b32_enc(key, kl, b32); uint8_t k2[64]; if (b32_dec(b32, k2, sizeof k2) != kl || memcmp(key, k2, kl)) abort(); }
        au_clean(o, sizeof o, body);
        for (char *q = o; *q; q++) if (*q == '\t' || *q == '\n' || *q == '\r') abort();      // o log é TSV de uma linha
        int nul = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (nul >= 0) { apps_shared(nul, body); close(nul); }                                 // filtro de atalhos do gestor
    }
    free(buf);
    return 0;
}

#ifdef FUZZ_STANDALONE // sem clang: roda os arquivos dados (o corpus) uma vez cada, para regressão com gcc + sanitizers
#include "standalone.h"
#endif
