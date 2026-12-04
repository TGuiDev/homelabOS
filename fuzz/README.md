# Fuzzing

Três fuzzers para o código que recebe entrada não confiável:

| Alvo | Arquivo | O que confere |
|---|---|---|
| Parser HTTP do homelabOS | `fuzz_homelabos.c` | erros de memória (ASan/UBSan) no cabeçalho, cookie, query, JSON do login, código TOTP e base32; IP só muda vindo do loopback; o log de auditoria nunca recebe tab ou quebra de linha |
| Parser HTTP e proxy da Hospedagem | `fuzz_hosting.c` | erros de memória no cabeçalho do painel, `fget`, cookie e na reescrita do proxy contador; **o cookie de sessão do painel (`hl`) nunca chega ao app**, qualquer que seja a mistura de cookies do navegador; corpo em pedaços nunca vira "corpo vazio" |
| Extrator de zip / tar.gz | `fuzz_unpack.py` | roda o script de extração real (`UNPACK_PY` de `hosting.c`) contra arquivos hostis (`..`, caminhos absolutos, links simbólicos e físicos, dispositivos, FIFOs, setuid, versões corrompidas) e confere que nada muda fora da pasta de destino e que dentro dela não sobra link, dispositivo nem setuid |

```sh
make fuzz-check                  # regressão rápida, só gcc: corpus com AddressSanitizer + 10 s do extrator (faz parte do make test)
make fuzz-run                    # 60 s em cada fuzzer (precisa de clang e compiler-rt: apt install clang libclang-rt-dev)
make fuzz-run FUZZ_SECONDS=3600  # rodada longa
```

Achados ficam em `fuzz/out/crash-*`. Para reproduzir: `./fuzz/fuzz_hosting fuzz/out/crash-...`. Depois de corrigir,
copie o arquivo para `fuzz/corpus/<alvo>/` para ele virar teste de regressão.

O primeiro byte de cada entrada é um "modo": bit 0 = a conexão veio do loopback; bit 1 = `trust_proxy` / `behind_proxy`;
bit 2 (só Hospedagem) = modo navegador, em que os bytes viram uma lista de cookies e o `hl` verdadeiro é inserido no meio.

## Achados

- **Linha de cabeçalho com 1 caractere antes do fim** (homelabOS e Hospedagem, painel e proxy): o laço que percorre as linhas
  avançava 2 bytes além do começo da linha e, numa linha como `X\r\n\r\n`, pulava o fim do cabeçalho. O corpo da requisição
  passava a ser lido como cabeçalho e a leitura podia passar do fim dos dados recebidos. Corrigido; regressão em
  `corpus/*/linha-1-caractere` e nos `test.sh` ("o corpo não vira cabeçalho").
