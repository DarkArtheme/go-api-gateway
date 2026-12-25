#!/usr/bin/env bash
# Развёртывание версии из GHCR на VM. Запуск из корня репозитория: sudo deploy/stand/deploy.sh <полный SHA коммита main>
# Повторный запуск пересоздаёт контейнеры: так сервис восстанавливают после изоляции.
set -euo pipefail

SHA=${1:-}
[[ $SHA =~ ^[0-9a-f]{40}$ ]] || { echo "Нужен полный SHA коммита" >&2; exit 1; }
REPO=darkartheme/go-api-gateway
cd "$(dirname "$0")/../.."

# Тег можно перезаписать, а digest нельзя, поэтому запускается именно digest.
digest() {
  local token
  token=$(curl -fsS "https://ghcr.io/token?scope=repository:$REPO/$1:pull" | jq -r .token)
  curl -fsSI -H "Authorization: Bearer $token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json' \
    -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
    -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
    "https://ghcr.io/v2/$REPO/$1/manifests/$SHA" \
    | tr -d '\r' | awk 'tolower($1) == "docker-content-digest:" {print $2}'
}

for service in gateway authsvc orders catalog; do
  value=$(digest "$service")
  [[ $value == sha256:* ]] || { echo "Нет образа $service для $SHA" >&2; exit 1; }
  export "${service^^}_DIGEST=$value"
  echo "$service $value"
done

docker compose -f compose.yaml -f deploy/stand/compose.stand.yaml up -d --wait --force-recreate --remove-orphans
