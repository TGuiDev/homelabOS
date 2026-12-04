#!/usr/bin/env bash
# Coloca HTTPS na frente dos painéis (ver docs/HTTPS.md).
#   sudo bash deploy/https.sh tailscale
#   sudo bash deploy/https.sh caddy <nome>        ex.: painel.casa.lan ou painel.meudominio.com
# Ajusta /etc/homelabos/homelab.conf (bind=127.0.0.1, secure_cookie=1, trust_proxy=1) e hosting.conf (behind_proxy=1),
# configura o proxy e reinicia os serviços. Mostra tudo e pede confirmação antes. Pode rodar de novo.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Rode com sudo: sudo bash $0 $*"; exit 1; }
MODE=${1:-}; NAME=${2:-}
OSC=/etc/homelabos/homelab.conf; HSC=/etc/homelabos/hosting.conf
case $MODE in
  tailscale) command -v tailscale >/dev/null || { echo "tailscale não está instalado (https://tailscale.com/download)"; exit 1; } ;;
  caddy) [ -n "$NAME" ] || { echo "uso: $0 caddy <nome>   (ex.: painel.casa.lan)"; exit 1; }
         [[ $NAME =~ ^[A-Za-z0-9.-]+$ ]] || { echo "nome inválido: $NAME"; exit 1; }
         command -v caddy >/dev/null || { echo "caddy não está instalado (apt install caddy)"; exit 1; } ;;
  *) echo "uso: $0 tailscale | caddy <nome>"; exit 1 ;;
esac
[ -e "$OSC" ] || { echo "Não achei $OSC. Instale antes: sudo bash deploy/install.sh"; exit 1; }
OSP=$(sed -n 's/^port=//p' "$OSC"); OSP=${OSP:-80}
HSP=""; [ -e "$HSC" ] && { HSP=$(sed -n 's/^port=//p' "$HSC"); HSP=${HSP:-8430}; }

setkv() { # setkv arquivo chave valor: troca a linha (comentada ou não) ou acrescenta
  if grep -qE "^#?$2=" "$1"; then sed -i -E "s|^#?$2=.*|$2=$3|" "$1"; else printf '%s=%s\n' "$2" "$3" >> "$1"; fi
}

echo "Vai fazer:"
echo "  $OSC: bind=127.0.0.1 secure_cookie=1 trust_proxy=1 (hoje: bind=$(sed -n 's/^bind=//p' "$OSC"))"
[ -n "$HSP" ] && echo "  $HSC: behind_proxy=1"
if [ "$MODE" = tailscale ]; then
  echo "  tailscale serve: https :443 -> 127.0.0.1:$OSP${HSP:+, https :8443 -> 127.0.0.1:$HSP}"
else
  echo "  /etc/caddy/Caddyfile.d/homelabos.caddy: https://$NAME -> 127.0.0.1:$OSP${HSP:+, https://$NAME:8443 -> 127.0.0.1:$HSP}"
  echo "  /etc/caddy/Caddyfile: acrescenta 'import Caddyfile.d/*.caddy' se faltar (cópia em Caddyfile.bak)"
fi
echo "  reinicia homelabos${HSP:+ e hosting}"
echo "Depois disso o painel só abre por HTTPS (o login por http:// para de funcionar, de propósito)."
read -rp "Continuar? [s/N] " ok; [[ $ok =~ ^[sSyY]$ ]] || { echo "Nada foi alterado."; exit 0; }

cp -a "$OSC" "$OSC.bak"
setkv "$OSC" bind 127.0.0.1; setkv "$OSC" secure_cookie 1; setkv "$OSC" trust_proxy 1
[ -n "$HSP" ] && { cp -a "$HSC" "$HSC.bak"; setkv "$HSC" behind_proxy 1; }

if [ "$MODE" = tailscale ]; then
  tailscale serve --bg --https=443 "http://127.0.0.1:$OSP"
  [ -n "$HSP" ] && tailscale serve --bg --https=8443 "http://127.0.0.1:$HSP"
  HOSTN=$(tailscale status --json 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))' 2>/dev/null || echo "<máquina>.<tailnet>.ts.net")
else
  install -d /etc/caddy/Caddyfile.d
  { printf '%s {\n\treverse_proxy 127.0.0.1:%s\n\theader Strict-Transport-Security "max-age=31536000"\n' "$NAME" "$OSP"
    [[ $NAME == *.* && $NAME != *.lan && $NAME != *.local && $NAME != *.home* ]] || printf '\ttls internal\n'
    printf '}\n'
    if [ -n "$HSP" ]; then
      printf '%s:8443 {\n\treverse_proxy 127.0.0.1:%s\n' "$NAME" "$HSP"
      [[ $NAME == *.* && $NAME != *.lan && $NAME != *.local && $NAME != *.home* ]] || printf '\ttls internal\n'
      printf '}\n'
    fi; } > /etc/caddy/Caddyfile.d/homelabos.caddy
  grep -q 'import Caddyfile.d/\*.caddy' /etc/caddy/Caddyfile 2>/dev/null || { cp -a /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak 2>/dev/null || true; printf '\nimport Caddyfile.d/*.caddy\n' >> /etc/caddy/Caddyfile; }
  caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
  systemctl reload caddy || systemctl restart caddy
  HOSTN=$NAME
fi

systemctl restart homelabos; [ -n "$HSP" ] && systemctl restart hosting
echo
echo "Pronto. Painel: https://$HOSTN${HSP:+   Hospedagem: https://$HOSTN:8443}"
echo "Configurações antigas guardadas em $OSC.bak${HSP:+ e $HSC.bak}."
[ "$MODE" = caddy ] && grep -q "tls internal" /etc/caddy/Caddyfile.d/homelabos.caddy && echo "Certificado da CA local do Caddy: rode 'caddy trust' aqui e importe a raiz nos outros aparelhos (ver docs/HTTPS.md)."
true
