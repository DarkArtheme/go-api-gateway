// Команда responder принимает события Falco и изолирует скомпрометированный контейнер.
// Запускается на VM как служба systemd, а не в контейнере.
package main

import (
	"flag"
	"os"
	"sync"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/responder"
	"github.com/DarkArtheme/go-api-gateway/internal/service"
)

func main() {
	os.Exit(run())
}

func run() int {
	path := flag.String("config", "/etc/gateway-responder/config.yaml", "файл настроек")
	validate := flag.Bool("validate", false, "проверить настройки и выйти")
	flag.Parse()

	logger := service.NewLogger("responder")
	cfg, err := responder.LoadConfig(*path)
	if err != nil {
		logger.Error("настройки не загружены", "error", err.Error())
		return 1
	}
	if *validate {
		return 0
	}
	audit, err := os.OpenFile(cfg.AuditLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		logger.Error("журнал инцидентов не открыт", "error", err.Error())
		return 1
	}
	defer func() { _ = audit.Close() }()

	ctx, stop := service.SignalContext()
	defer stop()
	r := responder.New(cfg, responder.NewDocker(cfg.DockerSocket), audit, logger)
	var wg sync.WaitGroup
	wg.Go(func() { r.Run(ctx) })

	logger.Info("режим работы", "mode", cfg.Mode)
	err = service.Serve(ctx, logger, 5*time.Second, service.NewServer(cfg.Listen, r.Handler()))
	stop()
	wg.Wait()
	if err != nil {
		logger.Error("обработчик остановлен с ошибкой", "error", err.Error())
		return 1
	}
	return 0
}
