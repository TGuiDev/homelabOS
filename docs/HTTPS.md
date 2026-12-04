# HTTPS na frente do painel

O homelabOS e a Hospedagem falam HTTP puro. Na rede de casa isso significa que qualquer um que consiga escutar o tráfego (Wi-Fi
aberto, um aparelho comprometido) lê o cookie de sessão. A solução é deixar os painéis só em `127.0.0.1` e colocar na frente um
proxy que fala HTTPS. Duas opções, das mais simples para as mais flexíveis:

| | Tailscale Serve | Caddy |
|---|---|---|
| Certificado | automático (`*.ts.net`) | automático (domínio público) ou CA local (`tls internal`) |
| Quem acessa | só aparelhos da sua tailnet | quem alcança a porta (LAN, ou internet se você abrir) |
| Precisa de domínio | não | sim, ou instalar a CA local nos aparelhos |

O script `deploy/https.sh` faz os dois:

```sh
sudo bash deploy/https.sh tailscale            # homelabOS em https://<máquina>.<tailnet>.ts.net, Hospedagem na porta 8443
sudo bash deploy/https.sh caddy painel.casa.lan  # escreve /etc/caddy/Caddyfile.d/homelabos.caddy e recarrega o Caddy
```

Ele mostra o que vai mudar e pede confirmação antes. Em resumo:

1. `homelab.conf`: `bind=127.0.0.1`, `secure_cookie=1` e `trust_proxy=1`.
2. `hosting.conf`: `behind_proxy=1` (o `bind` da Hospedagem fica como está, porque é nele que os apps publicados escutam).
3. Configura o Tailscale Serve ou o Caddy apontando para `127.0.0.1:<porta>` de cada painel.
4. Reinicia os serviços.

## O que cada opção da configuração faz

- `secure_cookie=1` (homelabOS): o cookie de sessão sai sempre com `Secure`, então o navegador nunca o manda por HTTP. Sem isso
  ele já sai com `Secure` quando o proxy local avisa `X-Forwarded-Proto: https`.
  **Atenção:** com `secure_cookie=1` o login por `http://` deixa de funcionar (o navegador descarta o cookie). É de propósito.
- `trust_proxy=1` (homelabOS): o IP do cliente passa a ser o **último** endereço do `X-Forwarded-For` quando a conexão vem do
  loopback. Sem isso todos os logins pareceriam vir de `127.0.0.1`: o limite de tentativas (5 erros bloqueiam o IP por 15 min)
  bloquearia todo mundo junto, e o log de auditoria não diria de onde veio cada acesso. Só ligue se houver mesmo um proxy na
  frente: qualquer processo local pode mandar esse cabeçalho.
- `behind_proxy=1` (Hospedagem): aceita `X-Forwarded-*` vindos do proxy sem tratar a requisição como "vinda da internet" (que só
  pode chamar `/hook/`) e usa o último `X-Forwarded-For` como IP no log de auditoria.

## Fazer à mão

### Tailscale Serve

```sh
sudo tailscale serve --bg --https=443 http://127.0.0.1:80      # porta do homelabOS (port= no homelab.conf)
sudo tailscale serve --bg --https=8443 http://127.0.0.1:8430   # Hospedagem
tailscale serve status
```

O certificado precisa de HTTPS ligado na tailnet (admin console → DNS → HTTPS Certificates).

### Caddy

```caddy
painel.casa.lan {
	tls internal                  # sem domínio público; com domínio, apague a linha e o Caddy pega um certificado Let's Encrypt
	reverse_proxy 127.0.0.1:80
	header Strict-Transport-Security "max-age=31536000"
}
painel.casa.lan:8443 {
	tls internal
	reverse_proxy 127.0.0.1:8430
}
```

Com `tls internal`, instale a CA do Caddy nos aparelhos (`caddy trust` na máquina; nos outros, importe
`/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt`).

## Limites

- Os apps publicados pela Hospedagem continuam em HTTP nas portas deles (ou em HTTPS pelo Cloudflare Tunnel). O cookie do painel
  com `Secure` não vai para eles por HTTP, o que é bom.
- O atalho de um app no homelabOS abre `http://<mesmo host>:<porta>`. Pelo nome `*.ts.net` isso só funciona se a Hospedagem
  escutar no IP do Tailscale (ou em `0.0.0.0`).
