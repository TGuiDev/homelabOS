#!/usr/bin/env bash
# Teste hermético do homelabOS: sobe o servidor numa porta de teste, com pastas temporárias, e confere login, CSRF, gestor,
# gerenciador de arquivos (fuga da pasta compartilhada) e proteção contra conexões lentas. Não toca em nada do sistema.
# Uso: ./test.sh   (precisa de gcc, curl, python3)
set -u
cd "$(dirname "$0")"
T=$(mktemp -d "$PWD/.t.XXXXXX")
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$T"' EXIT
PORT=18500; BASE=http://127.0.0.1:$PORT
fail=0; ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1  ($2)"; fi; }

gcc -O2 -Wall -Wextra -Wno-format-truncation -pthread -o "$T/homelabos" server.c || { echo "compilação falhou"; exit 1; }

mkdir -p "$T/root/docs" "$T/data" "$T/outside"
echo segredo > "$T/outside/passwd.txt"; echo publico > "$T/root/docs/a.txt"
ln -s "$T/outside" "$T/root/fuga"                       # link que aponta para fora da pasta compartilhada
ln -s "$T/outside/passwd.txt" "$T/root/fuga.txt"

HASH=$(printf 'senha-do-admin' | "$T/homelabos" --hash | cut -d= -f2)
conf() { cat > "$T/homelab.conf" <<EOF
port=$PORT
bind=127.0.0.1
root=$T/root
web=$PWD/web
data=$T/data
admin=ana
manager=beto
password_hash=$HASH
EOF
}
conf
check "hash novo é PBKDF2 e confere com o hashlib do Python" 'python3 - "$HASH" <<PY
import sys, hashlib
_, it, salt, h = sys.argv[1].split("\$")
sys.exit(0 if hashlib.pbkdf2_hmac("sha256", b"senha-do-admin", bytes.fromhex(salt), int(it)).hex() == h else 1)
PY'
check "--hash recusa senha curta" '! printf curta | "$T/homelabos" --hash 2>/dev/null'

# sem senha configurada: recusa escutar fora do loopback
printf 'port=18501\nbind=0.0.0.0\nroot=%s\nweb=%s/web\ndata=%s/d2\n' "$T/root" "$PWD" "$T" > "$T/open.conf"
check "sem senha + bind fora do loopback => recusa subir" '! timeout 3 "$T/homelabos" -c "$T/open.conf" 2>&1 | grep -q "em http" && timeout 3 "$T/homelabos" -c "$T/open.conf" 2>&1 | grep -q recusado'

# gestor: a senha só nasce pelo terminal do servidor
check "--manager-password grava a senha do gestor (0600, PBKDF2)" 'printf "senha-do-beto\n" | "$T/homelabos" -c "$T/homelab.conf" --manager-password 2>/dev/null; [ "$(stat -c %a "$T/data/beto.pw")" = 600 ] && grep -q "^pbkdf2\\$" "$T/data/beto.pw"'

# histórico de 30 dias: semeia trend.bin e state.txt antes de subir o servidor (formato: cabeçalho + 8640 x {u32 t; u16 n, nt; 7 floats})
python3 - "$T/data" <<'PY'
import struct, time, json, sys
d = sys.argv[1]; now = int(time.time()); N, ST = 8640, 300
f = bytearray(b"homelabOS-trnd1\0" + bytes(N * 36))
def put(t, cpu, cpum, temp, tempm, w, wm, wh, n=300, nt=300):
    o = 16 + (t // ST) % N * 36; f[o:o + 36] = struct.pack("<IHH7f", t, n, nt, cpu, cpum, temp, tempm, w, wm, wh)
h1 = (now - 3600) // ST * ST; put(h1, 42, 90, 55, 61, 20, 35, 1.667)                  # 1 h atrás
hh = (now - 2 * 86400) // 3600 * 3600; put(hh, 10, 50, 40, 44, 10, 12, 0.833); put(hh + 300, 30, 70, 50, 58, 30, 40, 2.5, nt=0)  # 2 dias: mesma hora
t10 = (now - 10 * 86400) // 7200 * 7200; put(t10, 55, 60, 45, 47, 25, 26, 2.0)         # 10 dias
t31 = (now - 31 * 86400) // ST * ST; put(t31, 99, 99, 99, 99, 99, 99, 9.0)             # 31 dias: já passou do prazo
open(d + "/trend.bin", "wb").write(f)
json.dump({"h1": h1, "hh": hh, "t10": t10, "t31": t31}, open(d + "/../seed.json", "w"))
open(d + "/state.txt", "w").write("price 1.0000\nsince 2026-10-30\nday 2026-10-30 1.5\nday 2026-10-31 2.5\nday 2026-11-01 3.25\nday 2026-11-02 0.75\n")
PY

srv() { "$T/homelabos" -c "$T/homelab.conf" 2>>"$T/$1" & SRV=$!; sleep 1; }
srv err.log
H=(-H "X-Requested-With: homelabos")
login() { curl -s -m 20 -c "$T/ck.$1" -o /dev/null -w "%{http_code}" "${H[@]}" --data "{\"user\":\"$1\",\"password\":\"$2\"}" $BASE/api/login; }
get() { curl -s -m 10 -b "$T/ck.$1" "$BASE$2"; }          # get USER PATH
code() { curl -s -m 10 -o /dev/null -w "%{http_code}" -b "$T/ck.$1" "${@:3}" "$BASE$2"; }

check "sem sessão => 401" '[ "$(curl -s -o /dev/null -w %{http_code} $BASE/api/metrics)" = 401 ]'
check "login sem o cabeçalho anti-CSRF => 403" '[ "$(curl -s -o /dev/null -w %{http_code} --data "{\"user\":\"ana\",\"password\":\"senha-do-admin\"}" $BASE/api/login)" = 403 ]'
check "senha errada => 401" '[ "$(login ana errada)" = 401 ]'
check "admin entra com a senha certa" '[ "$(login ana senha-do-admin)" = 200 ]'
check "/api/me devolve o nome configurado e o papel admin" 'get ana /api/me | grep -q "\"user\":\"ana\".*\"role\":\"admin\""'
check "cookie é HttpOnly, SameSite=Strict e vale 7 dias" 'curl -s -D - -o /dev/null "${H[@]}" --data "{\"user\":\"ana\",\"password\":\"senha-do-admin\"}" $BASE/api/login | grep -qi "^set-cookie: hl=[0-9a-f]\{32\}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800"'
check "POST autenticado sem o cabeçalho anti-CSRF => 403 (poweroff não dispara)" '[ "$(code ana /api/power/poweroff -X POST)" = 403 ]'
check "POST autenticado de outra origem (cabeçalho errado) => 403" '[ "$(code ana /api/fs/delete?path=/docs/a.txt -X POST -H "X-Requested-With: x")" = 403 ] && [ -e "$T/root/docs/a.txt" ]'
check "cookie com nome parecido (xhl=) não autentica" 'TOK=$(awk "/hl\t/ {print \$7}" "$T/ck.ana"); [ "$(curl -s -o /dev/null -w %{http_code} -H "Cookie: xhl=$TOK" $BASE/api/me)" = 401 ] && [ "$(curl -s -o /dev/null -w %{http_code} -H "Cookie: a=b; hl=$TOK" $BASE/api/me)" = 200 ]'
check "token curto/prefixo não autentica" 'TOK=$(awk "/hl\t/ {print \$7}" "$T/ck.ana"); [ "$(curl -s -o /dev/null -w %{http_code} -H "Cookie: hl=${TOK:0:31}" $BASE/api/me)" = 401 ]'
check "linha de 1 caractere no fim do cabeçalho: o corpo não vira cabeçalho (achado do fuzzer)" 'TOK=$(awk "/hl\t/ {print \$7}" "$T/ck.ana"); R=$(printf "GET /api/me HTTP/1.1\r\nX\r\n\r\nCookie: hl=%s\r\n\r\n" "$TOK" | python3 -c "import socket,sys; s=socket.create_connection((\"127.0.0.1\",$PORT)); s.sendall(sys.stdin.buffer.read()); print(s.recv(200).decode(errors=\"replace\").split(chr(13))[0])"); echo "$R" | grep -q " 401"'

# gerenciador de arquivos
check "lista a pasta compartilhada" 'get ana "/api/fs/list?path=/docs" | grep -q a.txt'
check "../ não escapa da pasta compartilhada" 'get ana "/api/fs/get?path=/../outside/passwd.txt" | grep -q -v segredo; ! get ana "/api/fs/get?path=%2e%2e/outside/passwd.txt" | grep -q segredo'
check "link simbólico para fora não lê (diretório)" '! get ana "/api/fs/list?path=/fuga" | grep -q passwd.txt'
check "link simbólico para fora não lê (arquivo)" '! get ana "/api/fs/get?path=/fuga.txt" | grep -q segredo'
check "upload com / no nome é recusado" '[ "$(code ana "/api/fs/upload?path=/docs&name=../x.txt" -X POST "${H[@]}" --data x)" = 400 ] && [ ! -e "$T/root/x.txt" ] && [ ! -e "$T/x.txt" ]'
check "upload normal funciona" '[ "$(code ana "/api/fs/upload?path=/docs&name=novo.txt" -X POST "${H[@]}" --data ola)" = 200 ] && [ "$(cat "$T/root/docs/novo.txt")" = ola ]'
check "arquivo enviado nunca roda como página (CSP sandbox + text/plain)" 'echo "<script>1</script>" > "$T/root/docs/p.html"; curl -s -D - -b "$T/ck.ana" "$BASE/api/fs/get?path=/docs/p.html" | tr -d "\r" | grep -qi "^content-type: text/plain" '
check "a pasta raiz não pode ser apagada" '[ "$(code ana "/api/fs/delete?path=/" -X POST "${H[@]}")" = 403 ] && [ -d "$T/root" ]'

# estático
check "../ na rota estática é recusado" '[ "$(curl -s -o /dev/null -w %{http_code} --path-as-is $BASE/../server.c)" != 200 ] && ! curl -s --path-as-is "$BASE/%2e%2e/server.c" | grep -q getrandom'
check "página inicial traz CSP e não permite iframe" 'curl -s -D - -o /dev/null $BASE/ | tr -d "\r" | grep -qi "^content-security-policy: default-src .self.*frame-ancestors .none" && curl -s -D - -o /dev/null $BASE/ | grep -qi "^x-frame-options: DENY"'

# gestor
check "gestor com senha entra" '[ "$(login beto senha-do-beto)" = 200 ] && get beto /api/me | grep -q "\"role\":\"gestor\""'
check "gestor não vê arquivos nem desliga" '[ "$(code beto "/api/fs/list?path=/")" = 403 ] && [ "$(code beto /api/power/poweroff -X POST "${H[@]}")" = 403 ]'
SETUP() { curl -s -o /dev/null -w "%{http_code}" "${H[@]}" --data "{\"user\":\"beto\",\"password\":\"$1\",\"code\":\"$2\"}" $BASE/api/setup; }
check "sem convite armado, ninguém define a senha do gestor (nem 'primeiro acesso' na tela de login)" 'rm -f "$T/data/beto.pw"; R=$(SETUP tomei-a-conta QUALQUER); [ "$R" = 403 ] && [ ! -e "$T/data/beto.pw" ] && [ "$(login beto qualquer-coisa)" = 401 ] && ! curl -s "${H[@]}" --data "{\"user\":\"beto\",\"password\":\"x\"}" $BASE/api/login | grep -qi primeiro'
printf 'senha-velha-do-beto\n' | "$T/homelabos" -c "$T/homelab.conf" --manager-password 2>/dev/null
check "armar o convite imprime um código de 8 caracteres e aposenta a senha antiga" 'CODE=$("$T/homelabos" -c "$T/homelab.conf" --invite-manager 2>/dev/null); [ ${#CODE} = 8 ] && [ ! -e "$T/data/beto.pw" ] && [ -e "$T/data/beto.pw.old" ] && [ "$(stat -c %a "$T/data/beto.invite")" = 600 ] && [ "$(login beto senha-velha-do-beto)" = 409 ]'
check "com convite, o login do gestor pede 'primeiro acesso' (setup)" 'curl -s "${H[@]}" --data "{\"user\":\"beto\",\"password\":\"x\"}" $BASE/api/login | grep -q "\"setup\":1"'
check "código errado => 403 e nada é gravado" '[ "$(SETUP senha-nova-do-beto ZZZZZZZZ)" = 403 ] && [ ! -e "$T/data/beto.pw" ]'
check "código certo mas senha curta => 400" '[ "$(SETUP curta "$CODE")" = 400 ] && [ ! -e "$T/data/beto.pw" ]'
check "código certo (aceita minúsculas) define a senha, entra e o convite é queimado" 'R=$(SETUP senha-nova-do-beto "$(echo $CODE | tr A-Z a-z)"); [ "$R" = 200 ] && [ ! -e "$T/data/beto.invite" ] && [ "$(login beto senha-nova-do-beto)" = 200 ] && [ "$(SETUP outra-senha-xx "$CODE")" = 403 ] && [ "$(login beto outra-senha-xx)" = 401 ]'
check "convite com validade 0 h já nasce expirado" 'C2=$("$T/homelabos" -c "$T/homelab.conf" --invite-manager 0 2>/dev/null); [ "$(SETUP senha-qualquer-1 "$C2")" = 403 ] && [ ! -e "$T/data/beto.pw" ]'
check "10 códigos errados (de IPs diferentes) queimam o convite; com 4 ele ainda existe" '"$T/homelabos" -c "$T/homelab.conf" --invite-manager >/dev/null 2>&1; for i in 1 2 3 4; do curl -s -o /dev/null -H "Cf-Connecting-Ip: 10.0.0.$i" "${H[@]}" --data "{\"user\":\"beto\",\"password\":\"x-senha-longa\",\"code\":\"ERRADO\"}" $BASE/api/setup; done; [ -e "$T/data/beto.invite" ] && for i in 5 6 7 8 9 10 11; do curl -s -o /dev/null -H "Cf-Connecting-Ip: 10.0.0.$i" "${H[@]}" --data "{\"user\":\"beto\",\"password\":\"x-senha-longa\",\"code\":\"ERRADO\"}" $BASE/api/setup; done; [ ! -e "$T/data/beto.invite" ]'
check "o administrador não é afetado pelo convite do gestor (IP diferente: o limitador é por IP)" '[ "$(curl -s -o /dev/null -w %{http_code} -H "Cf-Connecting-Ip: 9.9.9.9" "${H[@]}" --data "{\"user\":\"ana\",\"password\":\"senha-do-admin\"}" $BASE/api/login)" = 200 ]'
rm -f "$T/data/beto.invite"; mv "$T/data/beto.pw.old" "$T/data/beto.pw" 2>/dev/null; printf 'senha-do-beto\n' | "$T/homelabos" -c "$T/homelab.conf" --manager-password 2>/dev/null

# 2FA (TOTP): códigos calculados pelo hmac do Python, independente da implementação em C
totp() { python3 -c 'import sys,hmac,hashlib,base64,struct,time
k=base64.b32decode(sys.argv[1]+"="*(-len(sys.argv[1])%8)); s=int(time.time())//30+int(sys.argv[2])
h=hmac.new(k,struct.pack(">Q",s),hashlib.sha1).digest(); o=h[19]&15
print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))' "$1" "$2"; }
post() { curl -s -m 20 -b "$T/ck.$1" -H "Cf-Connecting-Ip: 10.7.0.1" "${H[@]}" --data "$3" "$BASE$2"; }        # post USER PATH JSON
pcode() { curl -s -m 20 -o /dev/null -w "%{http_code}" -b "$T/ck.$1" -H "Cf-Connecting-Ip: 10.7.0.1" "${H[@]}" --data "$3" "$BASE$2"; }
LOGIN2() { curl -s -m 20 -c "$T/ck.l2" -o "$T/l2.out" -w "%{http_code}" -H "Cf-Connecting-Ip: 10.9.$4.1" "${H[@]}" --data "{\"user\":\"$1\",\"password\":\"$2\",\"otp\":\"$3\"}" $BASE/api/login; }
check "2FA: começar exige a senha da conta" '[ "$(pcode ana /api/2fa/begin "{\"password\":\"errada\"}")" = 403 ] && ! get ana /api/me | grep -q "\"totp\":1"'
SEC=$(post ana /api/2fa/begin '{"password":"senha-do-admin"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["secret"])')
check "2FA: begin devolve segredo base32 de 160 bits e URI otpauth" '[ ${#SEC} = 32 ] && post ana /api/2fa/begin "{\"password\":\"senha-do-admin\"}" | grep -q "otpauth://totp/homelabOS:ana?secret="'
SEC=$(post ana /api/2fa/begin '{"password":"senha-do-admin"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["secret"])')
check "2FA: código errado não ativa" '[ "$(pcode ana /api/2fa/enable "{\"code\":\"000000\"}")" = 400 ] && [ ! -e "$T/data/ana.totp" ]'
check "2FA: código certo ativa (arquivo 0600) e /api/me mostra" '[ "$(pcode ana /api/2fa/enable "{\"code\":\"$(totp $SEC -1)\"}")" = 200 ] && [ "$(stat -c %a "$T/data/ana.totp")" = 600 ] && get ana /api/me | grep -q "\"totp\":1"'
check "2FA: senha certa sem código => 401 pedindo o código, sem cookie de sessão" 'R=$(curl -s -D - -H "Cf-Connecting-Ip: 10.9.1.1" "${H[@]}" --data "{\"user\":\"ana\",\"password\":\"senha-do-admin\"}" $BASE/api/login); echo "$R" | head -1 | grep -q " 401" && echo "$R" | grep -q "\"otp\":1" && ! echo "$R" | grep -qi "^set-cookie"'
check "2FA: código errado => 401" '[ "$(LOGIN2 ana senha-do-admin 123456 2)" = 401 ]'
check "2FA: senha errada com código certo => 401" '[ "$(LOGIN2 ana errada "$(totp $SEC 0)" 3)" = 401 ]'
check "2FA: senha + código certo => entra" '[ "$(LOGIN2 ana senha-do-admin "$(totp $SEC 0)" 4)" = 200 ] && get l2 /api/me | grep -q "\"role\":\"admin\""'
check "2FA: o mesmo código não vale duas vezes (nem um anterior a ele)" '[ "$(LOGIN2 ana senha-do-admin "$(totp $SEC 0)" 5)" = 401 ] && [ "$(LOGIN2 ana senha-do-admin "$(totp $SEC -1)" 6)" = 401 ]'
check "2FA: código com 2 passos de diferença (60 s) não vale" '[ "$(LOGIN2 ana senha-do-admin "$(totp $SEC 2)" 7)" = 401 ]'
check "2FA: desligar exige senha e código" '[ "$(pcode ana /api/2fa/disable "{\"password\":\"errada\",\"code\":\"$(totp $SEC 1)\"}")" = 403 ] && [ "$(pcode ana /api/2fa/disable "{\"password\":\"senha-do-admin\",\"code\":\"111111\"}")" = 403 ] && [ -e "$T/data/ana.totp" ]'
check "2FA: o gestor continua só com senha (2FA é por conta)" '[ "$(login beto senha-do-beto)" = 200 ]'
check "2FA: --2fa-off no terminal do servidor desliga (recuperação)" '"$T/homelabos" -c "$T/homelab.conf" --2fa-off ana 2>/dev/null && [ ! -e "$T/data/ana.totp" ] && [ "$(login ana senha-do-admin)" = 200 ]'
SEC=$(post ana /api/2fa/begin '{"password":"senha-do-admin"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["secret"])')
post ana /api/2fa/enable "{\"code\":\"$(totp $SEC -1)\"}" >/dev/null
check "2FA: desligar com senha + código válido funciona" '[ "$(pcode ana /api/2fa/disable "{\"password\":\"senha-do-admin\",\"code\":\"$(totp $SEC 0)\"}")" = 200 ] && [ ! -e "$T/data/ana.totp" ]'
check "2FA: com a ativação parada no meio (sem enable), o login segue só com senha" 'post ana /api/2fa/begin "{\"password\":\"senha-do-admin\"}" >/dev/null; [ "$(login ana senha-do-admin)" = 200 ]'

# auditoria
# ---- histórico de 30 dias ----
TRQ() { get ana "/api/trend?range=$1" | python3 -c "import sys,json; j=json.load(sys.stdin); s=json.load(open('$T/seed.json')); at=lambda k,t: j[k][(t-j['t0'])//j['step']]; $2"; }
check "histórico: arquivo circular de tamanho fixo (30 dias de 5 min) e 0600" '[ "$(stat -c %s "$T/data/trend.bin")" = $((16 + 8640 * 36)) ] && [ "$(stat -c %a "$T/data/trend.bin")" = 600 ]'
check "histórico 24 h: 288 pontos de 5 min, o intervalo atual já vem da memória" 'TRQ 1d "assert j[\"step\"]==300 and j[\"n\"]==288 and all(len(j[k])==288 for k in (\"cpu\",\"cpum\",\"temp\",\"tempm\",\"w\",\"wm\",\"kwh\")); assert j[\"cpu\"][-1] is not None and j[\"w\"][-1] > 0"'
check "histórico 24 h: o ponto de 1 h atrás tem média, máximo e kWh gravados; ponto sem medição é null" 'TRQ 1d "assert at(\"cpu\",s[\"h1\"])==42 and at(\"cpum\",s[\"h1\"])==90 and at(\"tempm\",s[\"h1\"])==61 and abs(at(\"kwh\",s[\"h1\"])-0.001667)<1e-5; assert at(\"cpu\",s[\"h1\"]-3600) is None"'
check "histórico 7 dias: pontos de 1 h somam kWh e ponderam médias (temperatura só onde houve sensor)" 'TRQ 7d "assert j[\"n\"]==168 and j[\"step\"]==3600; t=s[\"hh\"]; assert at(\"cpu\",t)==20 and at(\"cpum\",t)==70 and at(\"temp\",t)==40 and at(\"tempm\",t)==44 and at(\"w\",t)==20 and abs(at(\"kwh\",t)-0.003333)<1e-5"'
check "histórico 30 dias: pontos de 2 h; 10 dias atrás aparece, 31 dias atrás não" 'TRQ 30d "assert j[\"n\"]==360 and j[\"step\"]==7200 and at(\"cpu\",s[\"t10\"])==55 and 99 not in j[\"cpu\"] and 99 not in j[\"cpum\"]"'
check "histórico: consumo por mês a partir dos totais diários, com o preço do kWh" 'TRQ 30d "m={x[\"m\"]:x[\"k\"] for x in j[\"months\"]}; assert abs(m[\"2026-10\"]-4)<1e-6 and m[\"2026-11\"]>=4 and j[\"price\"]==1"'
check "histórico: gestor também vê; sem sessão => 401" 'get beto "/api/trend?range=7d" | grep -q "\"step\":3600" && [ "$(curl -s -o /dev/null -w %{http_code} "$BASE/api/trend")" = 401 ]'
check "auditoria: arquivo 0600 com login, falha de login, 2FA, upload e convite" '[ "$(stat -c %a "$T/data/audit.log")" = 600 ] && for a in login login-falhou 2fa-ligado 2fa-desligado arquivo-enviado convite-armado primeiro-acesso; do grep -q "	$a	" "$T/data/audit.log" || { echo "falta $a"; exit 1; }; done'
check "auditoria: /api/audit (admin) devolve JSON, mais recente primeiro" 'get ana "/api/audit?n=5" | python3 -c "import sys,json; e=json.load(sys.stdin)[\"entries\"]; assert len(e)==5 and e[0][\"ts\"]>=e[-1][\"ts\"] and all(k in e[0] for k in (\"user\",\"ip\",\"action\",\"detail\"))"'
check "auditoria: gestor não lê o log" '[ "$(code beto /api/audit)" = 403 ]'
check "auditoria: tab e quebra de linha no nome não quebram o formato" 'curl -s -o /dev/null -H "Cf-Connecting-Ip: 10.8.0.1" "${H[@]}" --data "{\"user\":\"x\\tfalso\\nlinha\",\"password\":\"y\"}" $BASE/api/login; awk -F"\t" "NF!=5{bad=1} END{exit bad}" "$T/data/audit.log"'
check "auditoria: senha nunca vai para o log" '! grep -q "senha-do-admin\|senha-do-beto" "$T/data/audit.log"'
check "auditoria: exclusão e renomeação de arquivo registradas com o caminho" 'code ana "/api/fs/rename?path=/docs/novo.txt&name=renomeado.txt" -X POST "${H[@]}" >/dev/null; code ana "/api/fs/delete?path=/docs/renomeado.txt" -X POST "${H[@]}" >/dev/null; grep -q "arquivo-renomeado	/docs/novo.txt -> renomeado.txt" "$T/data/audit.log" && grep -q "arquivo-excluido	/docs/renomeado.txt" "$T/data/audit.log"'

# proxy reverso (HTTPS na frente): cookie Secure e IP real
check "sem trust_proxy, X-Forwarded-For é ignorado (o IP é o da conexão)" 'curl -s -o /dev/null -H "X-Forwarded-For: 6.6.6.6" "${H[@]}" --data "{\"user\":\"proxyteste1\",\"password\":\"y\"}" $BASE/api/login; grep "proxyteste1" "$T/data/audit.log" | grep -q "	127.0.0.1	"'
check "X-Forwarded-Proto: https vindo do loopback => cookie Secure" 'curl -s -D - -o /dev/null -H "X-Forwarded-Proto: https" "${H[@]}" --data "{\"user\":\"beto\",\"password\":\"senha-do-beto\"}" $BASE/api/login | grep -qi "^set-cookie: hl=.*; Secure"'
kill $SRV; sleep 1
check "histórico: ao desligar, o intervalo em andamento vai para o disco" 'python3 -c "import struct,time,sys; f=open(\"$T/data/trend.bin\",\"rb\").read(); now=time.time(); sys.exit(0 if any(0<=now-struct.unpack_from(\"<IHH\",f,16+i*36)[0]<900 and struct.unpack_from(\"<IHH\",f,16+i*36)[1]>0 for i in range(8640)) else 1)"'
printf 'secure_cookie=1\ntrust_proxy=1\n' >> "$T/homelab.conf"
srv err3.log
check "trust_proxy=1: o IP é o ÚLTIMO do X-Forwarded-For (o que o proxy viu), não o que o cliente inventou" 'curl -s -o /dev/null -H "X-Forwarded-For: 6.6.6.6, 203.0.113.7" "${H[@]}" --data "{\"user\":\"proxyteste2\",\"password\":\"y\"}" $BASE/api/login; grep "proxyteste2" "$T/data/audit.log" | grep -q "	203.0.113.7	"'
check "trust_proxy=1: lixo no X-Forwarded-For não vira IP" 'curl -s -o /dev/null -H "X-Forwarded-For: <script>" "${H[@]}" --data "{\"user\":\"proxyteste3\",\"password\":\"y\"}" $BASE/api/login; grep "proxyteste3" "$T/data/audit.log" | grep -q "	127.0.0.1	"'
check "secure_cookie=1: cookie sempre Secure" 'curl -s -D - -o /dev/null "${H[@]}" --data "{\"user\":\"beto\",\"password\":\"senha-do-beto\"}" $BASE/api/login | grep -qi "^set-cookie: hl=.*; Secure"'

# formato antigo (30000 rodadas de sha256) continua valendo até a senha ser trocada
OLD=$(python3 - <<'PY'
import hashlib
salt = "0123456789abcdef"; pw = b"senha-antiga"
d = hashlib.sha256(salt.encode() + pw).digest()
for _ in range(30000): d = hashlib.sha256(d + pw).digest()
print(salt, d.hex())
PY
)
kill $SRV; sleep 1
conf; sed -i "s/^password_hash=.*/salt=${OLD% *}\npassword_hash=${OLD#* }/" "$T/homelab.conf"
srv err2.log
check "senha no formato antigo ainda entra (e o servidor avisa para regerar)" '[ "$(login ana senha-antiga)" = 200 ] && grep -q "formato antigo" "$T/err2.log"'

# conexões lentas não seguram o servidor
check "conexão que não envia o cabeçalho é derrubada em até ~6 s" 'python3 - <<PY
import socket, time
s = socket.create_connection(("127.0.0.1", $PORT)); t = time.time(); s.settimeout(9)
try: d = s.recv(10)
except Exception: d = b"timeout"
sys_ok = d == b"" and time.time() - t < 8
raise SystemExit(0 if sys_ok else 1)
PY'
check "conexão que pinga 1 byte por vez é derrubada em ~10 s (prazo total)" 'python3 - <<PY
import socket, time
s = socket.create_connection(("127.0.0.1", $PORT)); t = time.time(); closed = None
while time.time() - t < 25 and closed is None:
    s.send(b"G"); s.settimeout(3)
    try:
        if s.recv(10) == b"": closed = time.time() - t
    except socket.timeout: pass
raise SystemExit(0 if closed and closed < 16 else 1)
PY'
check "o servidor segue respondendo depois disso" '[ "$(curl -s -o /dev/null -w %{http_code} $BASE/)" = 200 ]'

echo; [ $fail = 0 ] && echo "TUDO OK" || { echo "HOUVE FALHAS"; tail -5 "$T/err.log"; }
exit $fail
