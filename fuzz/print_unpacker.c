// Imprime o script de extração (UNPACK_PY) exatamente como o hosting o usa, para o fuzz_unpack.py testar o código real.
#include "../hosting/hosting.h"
#include <stdio.h>
int main(void) { fputs(UNPACK_PY, stdout); return 0; }
