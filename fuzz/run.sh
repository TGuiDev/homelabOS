#!/usr/bin/env bash
# Roda os três fuzzers por N segundos cada (padrão 60). Achados viram arquivos crash-* em fuzz/out/.
#   make fuzz-run FUZZ_SECONDS=600
set -uo pipefail
cd "$(dirname "$0")"
S=${1:-60}
mkdir -p out/homelabos out/hosting
cd out
for f in homelabos hosting; do
  echo "==> fuzz_$f por $S s"
  ../fuzz_$f -max_total_time="$S" -max_len=4096 -print_final_stats=1 "$f" ../corpus/$f 2>&1 | grep -E "ERROR|SUMMARY|crash-|stat::number_of_executed_units"
done
echo "==> extrator de zip/tar por $S s"
../print_unpacker > unpack.py
python3 -I ../fuzz_unpack.py unpack.py "$S"
if ls crash-* >/dev/null 2>&1; then echo "ACHADOS em fuzz/out/"; exit 1; fi
echo "nenhum achado"
