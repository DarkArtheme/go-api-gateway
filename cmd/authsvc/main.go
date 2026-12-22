// Команда authsvc запускает учебный сервис аутентификации.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"log/slog"
	"os"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/authsvc"
	"github.com/DarkArtheme/go-api-gateway/internal/service"
)

func main() {
	check := flag.Bool("healthcheck", false, "проверить запущенный сервис и выйти")
	flag.Parse()
	if *check {
		os.Exit(service.Healthcheck("http://127.0.0.1:8082/healthz"))
	}

	logger := service.NewLogger("authsvc")
	if err := run(logger); err != nil {
		logger.Error("сервис остановлен с ошибкой", "error", err.Error())
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	key, err := signingKey(logger)
	if err != nil {
		return err
	}
	// Пароли приходят только из окружения: в репозитории их нет.
	user, err := authsvc.NewUser("user", os.Getenv("DEMO_USER_PASSWORD"), "user")
	if err != nil {
		return err
	}
	admin, err := authsvc.NewUser("admin", os.Getenv("DEMO_ADMIN_PASSWORD"), "user", "admin")
	if err != nil {
		return err
	}
	svc, err := authsvc.New(authsvc.Settings{
		Issuer:   service.Env("AUTH_ISSUER", "authsvc"),
		Audience: service.Env("AUTH_AUDIENCE", "api-gateway"),
		TTL:      15 * time.Minute,
	}, key, []authsvc.User{user, admin}, logger)
	if err != nil {
		return err
	}

	ctx, stop := service.SignalContext()
	defer stop()
	return service.Serve(ctx, logger, 10*time.Second,
		service.NewServer(service.Env("LISTEN_ADDR", ":8082"), svc.Handler()))
}

// signingKey читает ключ из файла или создаёт временный. С временным ключом
// после перезапуска прежние токены перестают действовать.
func signingKey(logger *slog.Logger) (ed25519.PrivateKey, error) {
	path := os.Getenv("AUTH_SIGNING_KEY_FILE")
	if path == "" {
		logger.Warn("AUTH_SIGNING_KEY_FILE не задан, создан временный ключ подписи")
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return authsvc.ParseKey(data)
}
