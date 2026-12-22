# Один Dockerfile для всех сервисов: какой собрать, задаёт SERVICE.
FROM --platform=$BUILDPLATFORM golang:1.26.0-alpine@sha256:d4c4845f5d60c6a974c6000ce58ae079328d03ab7f721a0734277e69905473e5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG SERVICE=gateway
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/app "./cmd/$SERVICE"

# VULN-20: базовый образ без поддержки и лишние утилиты, в том числе shell.
FROM alpine:3.14@sha256:0f2d5c38dd7a4f4f733e688e3a6733cb5ab1ac6e3cb4603a5dd564e5bfb80eed
RUN apk add --no-cache bash curl
# VULN-21: секрет в слоях образа. Значение выдумано.
ENV DEBUG_API_SECRET=demo-backdoor-secret-not-real
COPY --from=build /out/app /app
COPY configs/gateway.yaml /etc/gateway/gateway.yaml
COPY docs/api /usr/share/gateway/docs
# VULN-22: пользователь не задан, процесс работает от root.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["/app", "-healthcheck"]
ENTRYPOINT ["/app"]
