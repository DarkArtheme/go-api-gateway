#!/usr/bin/env bash
# Настройка VM стенда (Ubuntu Server). Запуск: sudo ./setup.sh <шаг>
# Шаги по порядку: packages, docker, ssh, audit, firewall, firewall-confirm, falco, responder
set -euo pipefail

FALCO_VERSION=0.45.2
GATEWAY_PORT=${GATEWAY_PORT:-18080}
ROLLBACK_SECONDS=180
HERE=$(cd "$(dirname "$0")" && pwd)

export DEBIAN_FRONTEND=noninteractive

die() { echo "Ошибка: $*" >&2; exit 1; }

packages() {
  apt-get update
  apt-get install -y ca-certificates curl gnupg nftables auditd unattended-upgrades jq
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
    > /etc/apt/apt.conf.d/20auto-upgrades
  systemctl enable --now unattended-upgrades
  install -m 0644 "$HERE/sysctl.conf" /etc/sysctl.d/60-stand.conf
  sysctl --system > /dev/null
}

docker_engine() {
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  # shellcheck source=/dev/null
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

ssh_hardening() {
  local user=${SUDO_USER:?запускайте через sudo} home
  home=$(getent passwd "$user" | cut -d: -f6)
  # Без ключа отключение паролей закрыло бы доступ к VM.
  [[ -s $home/.ssh/authorized_keys ]] || die "у пользователя $user нет ключа в authorized_keys"
  install -m 0644 "$HERE/sshd.conf" /etc/ssh/sshd_config.d/10-stand.conf
  if ! sshd -t; then
    rm /etc/ssh/sshd_config.d/10-stand.conf
    die "sshd не принял настройки, они отменены"
  fi
  systemctl reload ssh
  sshd -T | grep -E '^(permitrootlogin|passwordauthentication|authenticationmethods) '
  echo "Не закрывая эту сессию, проверьте вход в новой."
}

audit() {
  install -m 0640 "$HERE/audit.rules" /etc/audit/rules.d/50-stand.rules
  augenrules --load
  auditctl -l
}

firewall() {
  local wan
  wan=$(ip -4 route show default | awk '{print $5; exit}')
  [[ -n $wan ]] || die "не найден интерфейс маршрута по умолчанию"
  install -d -m 0755 /etc/stand
  sed -e "s/@WAN_IF@/$wan/g" -e "s/@GATEWAY_PORT@/$GATEWAY_PORT/g" "$HERE/nftables.nft" > /etc/stand/nftables.nft
  nft -c -f /etc/stand/nftables.nft
  systemctl stop stand-firewall-rollback.timer 2> /dev/null || true
  # Если правила закроют SSH, таймер сам их удалит.
  systemd-run --quiet --on-active="$ROLLBACK_SECONDS" --unit=stand-firewall-rollback \
    /usr/sbin/nft delete table inet stand
  nft -f /etc/stand/nftables.nft
  echo "Правила действуют $ROLLBACK_SECONDS с. Войдите по SSH в новой сессии и выполните: sudo $0 firewall-confirm"
}

firewall_confirm() {
  nft list table inet stand > /dev/null || die "правила уже отменены, повторите шаг firewall"
  systemctl stop stand-firewall-rollback.timer
  install -m 0644 "$HERE/stand-firewall.service" /etc/systemd/system/stand-firewall.service
  systemctl daemon-reload
  systemctl enable stand-firewall
  echo "Правила сохранены"
}

falco() {
  [[ -r /sys/kernel/btf/vmlinux ]] || die "в ядре нет BTF, modern_ebpf не заработает"
  curl -fsSL https://falco.org/repo/falcosecurity-packages.asc \
    | gpg --dearmor --yes -o /usr/share/keyrings/falco-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" \
    > /etc/apt/sources.list.d/falcosecurity.list
  apt-get update
  FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=modern_ebpf apt-get install -y "falco=$FALCO_VERSION"
  install -d -m 0750 /var/log/falco
  install -m 0644 "$HERE/falco/gateway_rules.yaml" /etc/falco/rules.d/gateway_rules.yaml
  install -m 0644 "$HERE/falco/gateway.yaml" /etc/falco/config.d/gateway.yaml
  /usr/bin/falco --validate /etc/falco/rules.d/gateway_rules.yaml
  systemctl restart falco-modern-bpf
  systemctl --no-pager --lines=5 status falco-modern-bpf
}

# Бинарник собирается заранее: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o deploy/stand/responder ./cmd/responder
responder() {
  [[ -x $HERE/responder ]] || die "нет файла $HERE/responder"
  install -m 0755 "$HERE/responder" /usr/local/bin/gateway-responder
  install -d -m 0700 /etc/gateway-responder
  [[ -e /etc/gateway-responder/config.yaml ]] \
    || install -m 0600 "$HERE/responder.yaml" /etc/gateway-responder/config.yaml
  [[ -e /etc/gateway-responder/env ]] \
    || install -m 0600 /dev/null /etc/gateway-responder/env
  gateway-responder -config /etc/gateway-responder/config.yaml -validate
  install -m 0644 "$HERE/gateway-responder.service" /etc/systemd/system/gateway-responder.service
  systemctl daemon-reload
  systemctl enable gateway-responder
  systemctl restart gateway-responder
  curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:2801/healthz
}

[[ $EUID -eq 0 ]] || die "нужны права root"
case ${1:-} in
  packages) packages ;;
  docker) docker_engine ;;
  ssh) ssh_hardening ;;
  audit) audit ;;
  firewall) firewall ;;
  firewall-confirm) firewall_confirm ;;
  falco) falco ;;
  responder) responder ;;
  *) sed -n '2,3s/^# //p' "$0"; exit 1 ;;
esac
