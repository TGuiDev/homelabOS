# homelabOS

Um painel minúsculo, sem dependências, para o servidor de casa, escrito em C. Dois programas, sem frameworks, sem banco de dados, sem etapa de build de JavaScript.

- **homelabOS**: métricas ao vivo (CPU, memória, temperatura, rede, potência com custo de energia), gerenciador de arquivos de uma pasta compartilhada, atalhos e login com dois fatores (TOTP) opcional e uma segunda conta opcional de "gestor". Logins, deploys, exclusões e outras mudanças ficam num log de auditoria que aparece no painel (*Atividade*).
- **Hospedagem** (`hosting/`): plataforma de apps no estilo Dokploy. Deploy pelo GitHub (webhook ou verificação periódica) ou por upload de zip/tar.gz, execução em container (Podman rootless) ou em processo com sandbox, bancos PostgreSQL/MariaDB, publicação por Cloudflare Tunnel e estatísticas de visitantes sem guardar IP.

| Visão geral | Hospedagem: aplicações |
|---|---|
| ![Visão geral](docs/screens/os-geral.png) | ![Aplicações](docs/screens/hosting-apps.png) |
| ![Arquivos](docs/screens/os-arquivos.png) | ![Estatísticas](docs/screens/hosting-stats.png) |

Mais: [login](docs/screens/login.png) · [sistema](docs/screens/os-sistema.png) · [energia](docs/screens/os-energia.png) · [atalhos](docs/screens/os-atalhos.png) · [celular](docs/screens/os-mobile.png) · [nova aplicação](docs/screens/hosting-nova.png) · [domínios](docs/screens/hosting-dominios.png)

## Começando

**Deixe um agente de IA instalar.** Cole este link no seu agente (Claude Code, Codex etc.) na máquina onde quer instalar. Ele lê o hardware, faz poucas perguntas, compila, instala e ajusta a configuração para aquela máquina. As senhas e o `sudo` ficam com você.

```
https://raw.githubusercontent.com/joaoaugusto-dev/homelabOS/main/INSTALL-AGENT.md
```

Ou instale à mão:

Precisa de Linux, `gcc` e `make`. A Hospedagem usa também `git`, `curl`, `python3` e, opcionalmente, `podman`, PostgreSQL, MariaDB e `cloudflared`.

```sh
make                 # compila homelabos/homelabos e hosting/hosting
make test            # testes herméticos + corpus de fuzzing (nada toca no seu sistema)
make fuzz-run        # opcional: libFuzzer nos parsers HTTP (precisa de clang), veja fuzz/README.md

# testar localmente, sem root
cp homelabos/homelab.conf.example homelabos/homelab.conf
./homelabos/homelabos --hash          # digite a senha e cole a linha password_hash no homelab.conf
(cd homelabos && ./homelabos -c homelab.conf)     # http://127.0.0.1:8080
```

Instalar os dois como serviços systemd (código em `/opt`, do root; dados em `/var/lib/homelabos`, de um usuário dedicado):

```sh
sudo bash deploy/install.sh --hosting
```

Por padrão os painéis escutam em `127.0.0.1`. Para acessar pela rede local, ponha `bind=<ip do servidor>` na configuração. O painel em si fala HTTP puro: coloque HTTPS na frente antes de sair de uma rede confiável. O [`docs/HTTPS.md`](docs/HTTPS.md) explica Tailscale Serve e Caddy, e `sudo bash deploy/https.sh tailscale` (ou `caddy <nome>`) configura tudo, inclusive o cookie `Secure`.

A Hospedagem usa o login do homelabOS: pergunta à porta do homelabOS quem é o dono do cookie e qual o papel. Detalhes em [`hosting/README.md`](hosting/README.md).

## Segurança, em resumo

Os dois programas foram endurecidos partindo do princípio de que o código é público e o atacante pode lê-lo. Leia o [`SECURITY.md`](SECURITY.md) para o modelo de ameaças, o que **não** é protegido e como reportar uma vulnerabilidade.

## Licença

MIT. Veja [`LICENSE`](LICENSE).
