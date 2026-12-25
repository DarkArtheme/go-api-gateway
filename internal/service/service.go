// Package service содержит общий код запуска: журнал, HTTP-серверы с плавной
// остановкой и проверку живости для контейнера.
package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// NewLogger создаёт журнал в формате JSON. Уровень задаёт LOG_LEVEL.
func NewLogger(name string) *slog.Logger {
	level := slog.LevelInfo
	if raw := os.Getenv("LOG_LEVEL"); raw != "" {
		// При ошибке остаётся уровень info.
		_ = level.UnmarshalText([]byte(raw))
	}
	h := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	return slog.New(h).With("service", name)
}

// SignalContext отменяется по SIGINT или SIGTERM.
func SignalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// Server объединяет HTTP-сервер и его сертификат, если он нужен.
type Server struct {
	*http.Server

	CertFile, KeyFile string
}

// NewServer создаёт сервер с безопасными таймаутами для внутреннего сервиса.
func NewServer(addr string, h http.Handler) Server {
	return Server{Server: &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}}
}

// Serve запускает серверы и ждёт отмены контекста или ошибки одного из них,
// после чего завершает начатые запросы.
func Serve(ctx context.Context, logger *slog.Logger, grace time.Duration, servers ...Server) error {
	errs := make(chan error, len(servers))
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			return fmt.Errorf("адрес %s: %w", s.Addr, err)
		}
		logger.Info("сервер запущен", "addr", ln.Addr().String(), "tls", s.CertFile != "")
		go func() {
			if s.CertFile != "" {
				errs <- s.ServeTLS(ln, s.CertFile, s.KeyFile)
				return
			}
			errs <- s.Serve(ln)
		}()
	}

	var result error
	select {
	case <-ctx.Done():
	case result = <-errs:
	}
	logger.Info("остановка")

	// Исходный контекст уже отменён, поэтому для завершения нужен новый.
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(stopCtx); err != nil {
			result = errors.Join(result, err)
		}
	}
	if errors.Is(result, http.ErrServerClosed) {
		return nil
	}
	return result
}

// Healthcheck запрашивает адрес и возвращает код завершения процесса. В образе
// нет ни shell, ни curl, поэтому контейнер проверяет себя тем же бинарником.
func Healthcheck(url string) int {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, resp.Status)
		return 1
	}
	return 0
}

// Env возвращает переменную окружения или значение по умолчанию.
func Env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
