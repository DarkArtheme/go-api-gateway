#!/usr/bin/env bash
# Развёртывание DefectDojo на VM стенда. Запуск: sudo ./setup.sh [папка установки]
set -euo pipefail

VERSION=3.6.200
DIR=${1:-/opt/defectdojo}
HERE=$(cd "$(dirname "$0")" && pwd)

secret() { openssl rand -hex "$1"; }

install -d -m 0750 "$DIR" "$DIR/docker/extra_settings"
curl -fsSL "https://raw.githubusercontent.com/DefectDojo/django-DefectDojo/$VERSION/docker-compose.yml" \
  -o "$DIR/docker-compose.yml"
install -m 0644 "$HERE/compose.override.yaml" "$DIR/docker-compose.override.yml"

# В исходном compose пароли общеизвестные. Свои создаются один раз и остаются на VM.
if [[ ! -e $DIR/.env ]]; then
  umask 077
  db=$(secret 24)
  cat > "$DIR/.env" <<ENV
DD_IMAGE_REGISTRY=docker.io
DJANGO_VERSION=$VERSION
NGINX_VERSION=$VERSION
DD_DATABASE_PASSWORD=$db
DD_DATABASE_URL=postgresql://defectdojo:$db@postgres:5432/defectdojo
DD_SECRET_KEY=$(secret 32)
DD_CREDENTIAL_AES_256_KEY=$(secret 16)
DD_ALLOWED_HOSTS=localhost,127.0.0.1
ENV
fi

cd "$DIR"
docker compose up -d --pull missing --quiet-pull
echo "Пароль администратора: cd $DIR && docker compose logs initializer | grep 'Admin password'"
