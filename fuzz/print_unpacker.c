// Imprime o script de extração (UNPACK_PY) exatamente como o hosting o usa, para o fuzz_unpack.py testar o código real.
#define HOSTING_NO_MAIN
#include "../hosting/hosting.c"
int main(void) { fputs(UNPACK_PY, stdout); return 0; }
