// Команда gateway запускает API-шлюз.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/config"
	"github.com/DarkArtheme/go-api-gateway/internal/gateway"
	"github.com/DarkArtheme/go-api-gateway/internal/service"
)

func main() {
	path := flag.String("config", "/etc/gateway/gateway.yaml", "путь к конфигурации")
	check := flag.Bool("healthcheck", false, "проверить запущенный шлюз и выйти")
	validate := flag.Bool("validate", false, "проверить конфигурацию и выйти")
	flag.Parse()

	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *validate {
		return
	}
	if *check {
		os.Exit(service.Healthcheck(adminURL(cfg.Admin.Addr) + "/healthz"))
	}

	logger := service.NewLogger("gateway")
	if err := run(cfg, logger); err != nil {
		logger.Error("шлюз остановлен с ошибкой", "error", err.Error())
		os.Exit(1)
	}
}

func run(cfg *config.Config, logger *slog.Logger) error {
	gw, err := gateway.New(cfg, logger)
	if err != nil {
		return err
	}
	ctx, stop := service.SignalContext()
	defer stop()

	bgCtx, cancel := context.WithCancel(ctx)
	var background sync.WaitGroup
	background.Go(func() { gw.Run(bgCtx) })
	defer background.Wait()
	defer cancel()

	return service.Serve(ctx, logger, cfg.Server.ShutdownTimeout,
		publicServer(cfg.Server, gw.Handler()),
		service.NewServer(cfg.Admin.Addr, gw.AdminHandler()),
	)
}

func publicServer(cfg config.Server, h http.Handler) service.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(!cfg.TLS.Enabled())
	return service.Server{
		CertFile: cfg.TLS.CertFile,
		KeyFile:  cfg.TLS.KeyFile,
		Server: &http.Server{
			Addr:              cfg.Addr,
			Handler:           h,
			Protocols:         protocols,
			ReadHeaderTimeout: cfg.ReadHeaderTimeout,
			ReadTimeout:       cfg.ReadTimeout,
			WriteTimeout:      cfg.WriteTimeout,
			IdleTimeout:       cfg.IdleTimeout,
			MaxHeaderBytes:    cfg.MaxHeaderBytes,
			// Предел стримов на соединение сдерживает атаки вида Rapid Reset.
			HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 128, PingTimeout: 15 * time.Second},
		},
	}
}

// adminURL превращает адрес listener в адрес для обращения с этой же машины.
func adminURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}
