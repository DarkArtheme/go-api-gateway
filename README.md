# go-api-gateway

> [!CAUTION]
> **Ветка `demo/vulnerable` намеренно уязвима.** Не запускайте её на машине, доступной из сети, и не берите
> отсюда код. Перечень уязвимостей — [VULNERABILITIES.md](VULNERABILITIES.md), исправленная версия — ветка `main`.

Учебный API-шлюз на Go для демонстрации процесса DevSecOps.

## Возможности

- Маршрутизация по хосту, префиксу пути и методу из YAML.
- Балансировка round-robin и least-connections, активные проверки здоровья, повтор на другом экземпляре,
  circuit breaker, таймауты.
- Проверка JWT (EdDSA) по JWKS сервиса аутентификации, роли на маршрутах.
- Ограничение частоты: общее по адресу клиента и отдельное по пользователю на каждом маршруте.
- HTTP/1.1, HTTP/2 (TLS или h2c), проксирование gRPC со стримами.
- Метрики Prometheus и журнал в JSON.

## Состав

| Каталог | Что внутри |
|---|---|
| `cmd/gateway`, `internal/gateway` | Шлюз |
| `cmd/authsvc` | Сервис аутентификации: выдаёт JWT, публикует JWKS |
| `cmd/orders`, `cmd/catalog` | Учебные сервисы за шлюзом: HTTP и gRPC |
| `configs/gateway.yaml` | Конфигурация шлюза |
| `test/` | Интеграционные тесты |
| `cmd/responder`, `internal/responder` | Автоматическое реагирование: событие Falco → изоляция контейнера → webhook |
| `deploy/stand` | Настройка VM: SSH, nftables, auditd, Falco, обработчик событий |
| `.github/`, `scripts/` | Пайплайн, пороги Quality Gates, приёмник webhook |
| `deploy/terraform` | Облачный аналог стенда. Служит для проверки IaC и не применяется |

## Запуск

```bash
cp .env.example .env   # задать два пароля не короче 12 символов
docker compose up --build -d --wait

set -a; . ./.env; set +a
TOKEN=$(curl -s localhost:18080/auth/token \
  -d "{\"username\":\"user\",\"password\":\"$DEMO_USER_PASSWORD\"}" | sed 's/.*"access_token":"\([^"]*\)".*/\1/')
curl -i localhost:18080/orders                                    # 401
curl -i localhost:18080/orders -H "Authorization: Bearer $TOKEN"  # 200
```

Описание API — [docs/api/gateway.md](docs/api/gateway.md).

## Разработка

```bash
go vet ./...
go test -race ./...
go run ./cmd/gateway -config configs/gateway.yaml -validate   # проверить конфигурацию
buf lint && buf generate                                      # после правки proto/
```

## Пайплайн

Тесты → CodeQL, OWASP Dependency-Check, tfsec, Docker Scout → Quality Gates → публикация в GHCR (только `main`).
Сканеры сборку не останавливают: решение принимает `scripts/quality_gate.py` по порогам из
`.github/quality-gates.toml`. Отсутствие отчёта — тоже отказ.

Нужны секреты `NVD_API_KEY`, `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`. До первого прогона запустите workflow «База NVD».

## Стенд

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o deploy/stand/responder ./cmd/responder
scp -r deploy/stand <vm>:            # дальше на VM, шаги по порядку
sudo ./stand/setup.sh packages       # docker, ssh, audit, firewall, firewall-confirm, falco, responder
```

Обработчик после установки только сообщает об инцидентах. Изоляция включается параметром `mode: enforce`
в `/etc/gateway-responder/config.yaml`.

## Ветки

- `main` — исправленная версия.
- `demo/vulnerable` — **намеренно уязвимая** версия для проверки сканеров. Не запускайте её на машине,
  доступной из сети.

## Ограничения

- Счётчики лимитов и состояние circuit breaker хранятся в памяти одного экземпляра шлюза.
- WebSocket не поддерживается.
- Сервис заказов хранит данные в памяти, поэтому у двух экземпляров списки разные.
- Учебные сервисы доверяют заголовкам `X-Auth-*` и должны быть доступны только из внутренней сети.
- Адрес клиента берётся из соединения. За внешним балансировщиком общий лимит будет считать его одним клиентом.

Лицензия — [MIT](LICENSE).
