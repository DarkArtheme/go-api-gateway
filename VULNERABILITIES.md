# Намеренно заложенные уязвимости

> **Внимание.** Эта ветка уязвима специально: на ней проверяются сканеры и автоматическое реагирование.
> Запускайте её только на изолированном стенде. Секреты в коде выдуманы.

Метки `VULN-NN` стоят в коде рядом с каждой уязвимостью, кроме зависимостей. В `main` этих уязвимостей нет.
Столбец «Кто должен найти» — ожидание до запуска сканеров, а не результат.

## Код (SAST)

| № | Уязвимость | CWE | Где | Кто должен найти |
|---|---|---|---|---|
| VULN-01 | Внедрение команд: `GET /_gw/diag/ping?host=` | CWE-78 | `internal/gateway/management.go` | CodeQL |
| VULN-02 | SSRF: `GET /_gw/diag/fetch?url=` | CWE-918 | `internal/gateway/management.go` | CodeQL |
| VULN-03 | Обход каталога: `GET /_gw/docs?file=` | CWE-22 | `internal/gateway/management.go` | CodeQL |
| VULN-04 | Подпись и срок действия JWT не проверяются | CWE-347 | `internal/auth/verifier.go` | CodeQL |
| VULN-05 | Секрет отладочного доступа в исходном коде | CWE-798 | `internal/gateway/gateway.go` | CodeQL |
| VULN-06 | Сертификат апстрима не проверяется | CWE-295 | `internal/gateway/upstream.go` | CodeQL |
| VULN-07 | Пароль в журнале при неудачном входе | CWE-532 | `internal/authsvc/authsvc.go` | CodeQL |

VULN-04 и VULN-01 образуют цепочку: поддельный токен с ролью `admin` открывает служебный API, а внедрение
команд даёт shell в контейнере.

## Зависимости (SCA)

| № | Зависимость | Пример уязвимости | Кто должен найти |
|---|---|---|---|
| VULN-10 | `github.com/golang-jwt/jwt/v5` v5.2.1 | CVE-2025-30204 | Dependency-Check |
| VULN-11 | `google.golang.org/grpc` v1.64.0 | CVE-2026-33186 | Dependency-Check |
| VULN-12 | `golang.org/x/net` v0.22.0 | CVE-2023-45288 | Dependency-Check |
| VULN-13 | `golang.org/x/crypto` v0.21.0 | CVE-2024-45337. Пакет `ssh` не используется, код недостижим | Dependency-Check |
| VULN-14 | `github.com/prometheus/client_golang` v1.11.0 | CVE-2022-21698 | Dependency-Check |
| VULN-15 | `gopkg.in/yaml.v3` от 2021-01-07 | CVE-2022-28948 | Dependency-Check |
| VULN-16 | Go 1.26.0 | Уязвимости стандартной библиотеки | Docker Scout, `govulncheck` |

## Контейнер

| № | Уязвимость | Где | Кто должен найти |
|---|---|---|---|
| VULN-20 | Базовый образ `alpine:3.14` без поддержки, есть shell и `curl` | `Dockerfile` | Docker Scout |
| VULN-21 | Секрет в переменной окружения образа | `Dockerfile` | Docker Scout |
| VULN-22 | Процесс работает от root | `Dockerfile` | Docker Scout |
| VULN-23 | Нет `read_only`, `cap_drop`, `no-new-privileges` | `compose.yaml` | Ручная проверка |

## Инфраструктура (IaC)

| № | Уязвимость | Где | Кто должен найти |
|---|---|---|---|
| VULN-30 | SSH открыт для `0.0.0.0/0` | `deploy/terraform/main.tf` | tfsec |
| VULN-31 | Диск VM не зашифрован | `deploy/terraform/main.tf` | tfsec |
| VULN-32 | Разрешён IMDSv1 | `deploy/terraform/main.tf` | tfsec |
| VULN-33 | Ключ KMS не меняется автоматически | `deploy/terraform/main.tf` | tfsec |
