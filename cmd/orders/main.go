// Команда orders запускает учебный HTTP-сервис заказов.
package main

import (
	"flag"
	"os"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/orders"
	"github.com/DarkArtheme/go-api-gateway/internal/service"
)

func main() {
	check := flag.Bool("healthcheck", false, "проверить запущенный сервис и выйти")
	flag.Parse()
	if *check {
		os.Exit(service.Healthcheck("http://127.0.0.1:8081/healthz"))
	}

	logger := service.NewLogger("orders")
	ctx, stop := service.SignalContext()
	defer stop()

	host, _ := os.Hostname()
	svc := orders.New(service.Env("INSTANCE", host))
	server := service.NewServer(service.Env("LISTEN_ADDR", ":8081"), svc.Handler())
	if err := service.Serve(ctx, logger, 10*time.Second, server); err != nil {
		logger.Error("сервис остановлен с ошибкой", "error", err.Error())
		stop()
		os.Exit(1) //nolint:gocritic // stop уже вызван
	}
}
