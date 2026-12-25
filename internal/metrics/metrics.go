// Package metrics описывает метрики шлюза для Prometheus.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics содержит набор метрик с собственным реестром.
type Metrics struct {
	registry *prometheus.Registry

	Requests     *prometheus.CounterVec
	Duration     *prometheus.HistogramVec
	Inflight     prometheus.Gauge
	RateLimited  *prometheus.CounterVec
	AuthFailures *prometheus.CounterVec
	Retries      *prometheus.CounterVec
	UpstreamUp   *prometheus.GaugeVec
	BreakerState *prometheus.GaugeVec
}

// New создаёт и регистрирует метрики. Значения меток берутся только из
// конфигурации и закрытых списков, поэтому клиент не может раздуть их число.
func New() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_requests_total",
			Help: "Обработанные запросы.",
		}, []string{"route", "method", "code"}),
		Duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gateway_request_duration_seconds",
			Help:    "Время обработки запроса.",
			Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		}, []string{"route"}),
		Inflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gateway_inflight_requests",
			Help: "Запросы в обработке.",
		}),
		RateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_rate_limited_total",
			Help: "Запросы, отклонённые ограничителем частоты.",
		}, []string{"route"}),
		AuthFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_auth_failures_total",
			Help: "Отказы в доступе по причинам.",
		}, []string{"reason"}),
		Retries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_upstream_retries_total",
			Help: "Повторные попытки на другом экземпляре.",
		}, []string{"upstream"}),
		UpstreamUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_upstream_healthy",
			Help: "Результат активной проверки: 1 при исправном экземпляре, 0 при неисправном.",
		}, []string{"upstream", "endpoint"}),
		BreakerState: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_breaker_state",
			Help: "Состояние circuit breaker: 0 closed, 1 half-open, 2 open.",
		}, []string{"upstream", "endpoint"}),
	}
	m.registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.Requests, m.Duration, m.Inflight, m.RateLimited, m.AuthFailures,
		m.Retries, m.UpstreamUp, m.BreakerState,
	)
	return m
}

// Handler отдаёт метрики.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{Registry: m.registry})
}

// MethodLabel сводит метод запроса к закрытому списку: имя метода выбирает
// клиент, и произвольные значения раздули бы число рядов.
func MethodLabel(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	}
	return "OTHER"
}
