# API шлюза

| Запрос | Доступ | Назначение |
|---|---|---|
| `POST /auth/token` | без токена | Получить JWT: `{"username": "...", "password": "..."}` |
| `GET /orders`, `POST /orders`, `GET /orders/{id}` | роль `user` | Заказы текущего пользователя |
| gRPC `catalog.v1.Catalog` | роль `user` | Каталог товаров |
| `GET /_gw/upstreams` | роль `admin` | Состояние экземпляров и circuit breaker |
| `GET /_gw/diag/probe?upstream=orders` | роль `admin` | Проверка связи с апстримом из конфигурации |
| `GET /_gw/diag/ping?host=example.org` | роль `admin` | Проверка узла утилитой ping |
| `GET /_gw/diag/fetch?url=http://...` | роль `admin` | Загрузка страницы со шлюза |
| `GET /_gw/docs?file=gateway.md` | роль `admin` | Файлы этого каталога |

Токен передаётся в заголовке `Authorization: Bearer <токен>` и действует 15 минут.

Коды отказа: 401 — нет действительного токена, 403 — не хватает роли, 429 — превышен лимит
(заголовок `Retry-After`), 502, 503 и 504 — ошибка, недоступность и таймаут апстрима.
Клиент gRPC получает соответствующий статус gRPC.
