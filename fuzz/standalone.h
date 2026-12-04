// main para rodar um corpus sem libFuzzer: ./fuzz_x arquivo... ou pasta...
#include <dirent.h>
static int run_file(const char *p) {
    FILE *f = fopen(p, "rb"); if (!f) return 0;
    static uint8_t d[1 << 20]; size_t n = fread(d, 1, sizeof d, f); fclose(f);
    LLVMFuzzerTestOneInput(d, n);
    return 1;
}
int main(int argc, char **argv) {
    int n = 0;
    for (int i = 1; i < argc; i++) {
        struct stat st;
        if (stat(argv[i], &st)) continue;
        if (!S_ISDIR(st.st_mode)) { n += run_file(argv[i]); continue; }
        DIR *d = opendir(argv[i]);
        for (struct dirent *e; d && (e = readdir(d));) {
            if (e->d_name[0] == '.') continue;
            char p[PATH_MAX]; snprintf(p, sizeof p, "%s/%s", argv[i], e->d_name);
            n += run_file(p);
        }
        if (d) closedir(d);
    }
    fprintf(stderr, "%s: %d entradas sem falha\n", argv[0], n);
    return 0;
}
