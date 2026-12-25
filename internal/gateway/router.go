package gateway

import (
	"net"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/DarkArtheme/go-api-gateway/internal/config"
	"github.com/DarkArtheme/go-api-gateway/internal/ratelimit"
)

// route описывает маршрут, готовый к работе.
type route struct {
	config.Route

	upstream *upstream
	limiter  *ratelimit.Limiter // nil, если лимит не задан
}

// matchesPath сравнивает путь с префиксом по границе сегмента:
// /orders подходит для /orders/1, но не для /orders-internal.
func (rt *route) matchesPath(p string) bool {
	prefix := strings.TrimSuffix(rt.PathPrefix, "/")
	rest, ok := strings.CutPrefix(p, prefix)
	return ok && (rest == "" || rest[0] == '/')
}

func (rt *route) matchesHost(host string) bool {
	return rt.Host == "" || strings.EqualFold(rt.Host, host)
}

func (rt *route) allowsMethod(method string) bool {
	return len(rt.Methods) == 0 || slices.Contains(rt.Methods, method)
}

// router выбирает маршрут. Более длинный префикс важнее, при равной длине
// маршрут с указанным хостом.
type router struct {
	routes []*route
}

func newRouter(routes []*route) *router {
	sorted := slices.Clone(routes)
	slices.SortStableFunc(sorted, func(a, b *route) int {
		if d := len(b.PathPrefix) - len(a.PathPrefix); d != 0 {
			return d
		}
		return len(b.Host) - len(a.Host)
	})
	return &router{routes: sorted}
}

// match возвращает маршрут или код ошибки: 404 либо 405.
func (rt *router) match(r *http.Request) (*route, int) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	code := http.StatusNotFound
	for _, candidate := range rt.routes {
		if !candidate.matchesPath(r.URL.Path) || !candidate.matchesHost(host) {
			continue
		}
		if candidate.allowsMethod(r.Method) {
			return candidate, http.StatusOK
		}
		code = http.StatusMethodNotAllowed
	}
	return nil, code
}

// safePath отклоняет неоднозначные пути. Если шлюз и апстрим по-разному
// поймут /public/../orders или %2f, правила доступа можно обойти.
func safePath(r *http.Request) bool {
	p := r.URL.Path
	if p == "" || p[0] != '/' || strings.ContainsAny(p, "\\\x00") {
		return false
	}
	raw := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		return false
	}
	clean := path.Clean(p)
	return p == clean || p == clean+"/"
}
