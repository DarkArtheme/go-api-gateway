package gateway

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/httpx"
	"github.com/DarkArtheme/go-api-gateway/internal/metrics"
	"github.com/DarkArtheme/go-api-gateway/internal/ratelimit"
)

const (
	headerRequestID = "X-Request-Id"
	noRoute         = "none"
	internalRoute   = "_gw"
)

// requestInfo накапливает сведения о запросе для журнала и метрик.
// Живёт в контексте одного запроса и меняется только его горутиной.
type requestInfo struct {
	id       string
	route    string
	subject  string
	endpoint string
}

type infoKey struct{}

func infoFrom(ctx context.Context) *requestInfo {
	info, _ := ctx.Value(infoKey{}).(*requestInfo)
	return info
}

// statusRecorder запоминает код ответа и размер тела.
type statusRecorder struct {
	http.ResponseWriter

	code  int
	bytes int64
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.code == 0 && code >= http.StatusOK {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += int64(n)
	return n, err
}

// Unwrap нужен http.ResponseController: через него работает Flush для стримов.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// observe образует внешний слой: идентификатор запроса, журнал, метрики и перехват паник.
func observe(m *metrics.Metrics, logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		info := &requestInfo{id: requestID(r), route: noRoute}
		r = r.WithContext(context.WithValue(r.Context(), infoKey{}, info))
		r.Header.Set(headerRequestID, info.id)
		w.Header().Set(headerRequestID, info.id)
		rec := &statusRecorder{ResponseWriter: w}

		m.Inflight.Inc()
		defer func() {
			m.Inflight.Dec()
			p := recover()
			if p != nil && p != http.ErrAbortHandler {
				logger.Error("паника при обработке запроса",
					"request_id", info.id, "panic", p, "stack", string(debug.Stack()))
				if rec.code == 0 {
					httpx.Error(rec, r, http.StatusInternalServerError, "внутренняя ошибка")
				}
			}
			if rec.code == 0 {
				rec.code = http.StatusOK
			}
			elapsed := time.Since(start)
			m.Requests.WithLabelValues(info.route, metrics.MethodLabel(r.Method), strconv.Itoa(rec.code)).Inc()
			m.Duration.WithLabelValues(info.route).Observe(elapsed.Seconds())
			logger.LogAttrs(r.Context(), slog.LevelInfo, "запрос",
				slog.String("request_id", info.id),
				slog.String("remote", r.RemoteAddr),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path), // без параметров: в них бывают секреты
				slog.String("proto", r.Proto),
				slog.String("route", info.route),
				slog.String("subject", info.subject),
				slog.String("endpoint", info.endpoint),
				slog.Int("code", rec.code),
				slog.Int64("bytes", rec.bytes),
				slog.Duration("duration", elapsed),
			)
			if p == http.ErrAbortHandler {
				panic(p) // сервер должен оборвать соединение
			}
		}()
		next.ServeHTTP(rec, r)
	})
}

// requestID принимает идентификатор клиента, только если он короткий и
// состоит из безопасных символов, иначе создаёт новый.
func requestID(r *http.Request) string {
	id := r.Header.Get(headerRequestID)
	if len(id) == 0 || len(id) > 64 {
		return rand.Text()
	}
	for _, c := range []byte(id) {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			return rand.Text()
		}
	}
	return id
}

// guard отсекает неоднозначные пути, ограничивает размер тела и частоту
// запросов с одного адреса. Лимит стоит до проверки токена, поэтому защищает
// и от перебора паролей.
func guard(limiter *ratelimit.Limiter, maxBody int64, m *metrics.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limiter != nil && !limiter.Allow(ratelimit.AddrKey(r.RemoteAddr)) {
			tooManyRequests(w, r, limiter, m)
			return
		}
		if !safePath(r) {
			httpx.Error(w, r, http.StatusBadRequest, "недопустимый путь")
			return
		}
		if maxBody > 0 && r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		next.ServeHTTP(w, r)
	})
}

func tooManyRequests(w http.ResponseWriter, r *http.Request, l *ratelimit.Limiter, m *metrics.Metrics) {
	m.RateLimited.WithLabelValues(infoFrom(r.Context()).route).Inc()
	w.Header().Set("Retry-After", strconv.Itoa(l.RetryAfter()))
	httpx.Error(w, r, http.StatusTooManyRequests, "слишком много запросов")
}
