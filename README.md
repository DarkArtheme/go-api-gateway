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
