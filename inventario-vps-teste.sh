#!/usr/bin/env bash
# inventario-vps-teste.sh
# SOMENTE LEITURA. Rode na VPS DE TESTE (nunca na de produção), depois de instalar o script.
# Mostra o que está instalado e escutando, e se cada serviço é texto legível ou binário.
OUT=/tmp/inventario.txt; : > "$OUT"
sec(){ printf '\n===== %s =====\n' "$1" >> "$OUT"; }
sec "PORTAS EM ESCUTA"; ss -tlnpu 2>&1 >> "$OUT"
sec "SERVICOS SYSTEMD ATIVOS (nao padrao)"
systemctl list-units --type=service --state=running --no-legend 2>&1 | awk '{print $1}' | grep -viE 'systemd|dbus|cron|rsyslog|getty|networkd|resolved|udev|polkit|snapd|unattended|multipathd|irqbalance|accounts|ssh\.service' >> "$OUT"
sec "UNIDADES: ExecStart de cada servico nao padrao"
for u in $(systemctl list-units --type=service --state=running --no-legend | awk '{print $1}' | grep -viE 'systemd|dbus|cron|rsyslog|getty|networkd|resolved|udev|polkit|snapd|unattended|multipathd|irqbalance|accounts'); do
  echo "--- $u"; systemctl cat "$u" 2>/dev/null | grep -E '^(ExecStart|User|WorkingDirectory)='
done >> "$OUT"
sec "EXECUTAVEIS: tipo (texto legivel ou binario?)"
for p in $(ss -tlnp 2>/dev/null | grep -oP 'users:\(\("\K[^"]+' | sort -u); do
  f=$(command -v "$p" 2>/dev/null || true); [ -n "$f" ] && { printf '%s -> ' "$f"; file -b "$f" | cut -c1-90; }
done >> "$OUT"
sec "ARQUIVOS DO SSHPLUS (nomes, sem conteudo)"
ls -la /opt/sshplus /etc/SSHPlus /usr/local/bin 2>&1 | head -60 >> "$OUT"
echo "Pronto: $OUT. Revise antes de enviar (apague IPs ou tokens, se houver)."
