// Команда catalog запускает учебный gRPC-сервис каталога.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"

	"github.com/DarkArtheme/go-api-gateway/internal/catalog"
	"github.com/DarkArtheme/go-api-gateway/internal/service"
)

func main() {
	check := flag.Bool("healthcheck", false, "проверить запущенный сервис и выйти")
	flag.Parse()
	if *check {
		if err := healthcheck("127.0.0.1:50051"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	logger := service.NewLogger("catalog")
	if err := run(logger); err != nil {
		logger.Error("сервис остановлен с ошибкой", "error", err.Error())
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	ctx, stop := service.SignalContext()
	defer stop()

	ln, err := net.Listen("tcp", service.Env("LISTEN_ADDR", ":50051"))
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	srv := catalog.NewServer(service.Env("INSTANCE", host))
	context.AfterFunc(ctx, srv.GracefulStop)
	logger.Info("сервер запущен", "addr", ln.Addr().String())
	return srv.Serve(ln)
}

func healthcheck(addr string) error {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := grpc_health_v1.NewHealthClient(conn).Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if err != nil {
		return err
	}
	if resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		return fmt.Errorf("статус %s", resp.GetStatus())
	}
	return nil
}
