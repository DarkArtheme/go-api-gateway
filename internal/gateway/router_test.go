package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DarkArtheme/go-api-gateway/internal/config"
)

func TestRouterMatch(t *testing.T) {
	r := newRouter([]*route{
		{Route: config.Route{Name: "root", PathPrefix: "/", Methods: []string{"GET"}}},
		{Route: config.Route{Name: "orders", PathPrefix: "/orders", Methods: []string{"GET"}}},
		{Route: config.Route{Name: "orders-host", PathPrefix: "/orders", Host: "shop.test", Methods: []string{"GET"}}},
		{Route: config.Route{Name: "reports", PathPrefix: "/orders/reports/"}},
	})
	tests := []struct {
		method, url, want string
		code              int
	}{
		{"GET", "http://x/orders", "orders", 200},
		{"GET", "http://x/orders/1", "orders", 200},
		{"GET", "http://x/orders-internal", "root", 200},
		{"GET", "http://SHOP.test:8080/orders", "orders-host", 200},
		{"PUT", "http://x/orders/reports/1", "reports", 200},
		{"PUT", "http://x/orders/1", "", 405},
	}
	for _, tt := range tests {
		got, code := r.match(httptest.NewRequest(tt.method, tt.url, nil))
		name := ""
		if got != nil {
			name = got.Name
		}
		if name != tt.want || code != tt.code {
			t.Errorf("%s %s: %q %d, нужно %q %d", tt.method, tt.url, name, code, tt.want, tt.code)
		}
	}
}

func TestSafePath(t *testing.T) {
	good := []string{"/", "/a", "/a/", "/a/b.txt", "/a%20b", "/..a"}
	bad := []string{"/a/../b", "/..", "/a/./b", "//a", "/a//b", "/a/%2e%2e/b", "/a%2fb", "/a%2Fb", "/a%5cb", "/a%00"}
	check := func(paths []string, want bool) {
		for _, p := range paths {
			r, err := http.NewRequest(http.MethodGet, "http://x"+p, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := safePath(r); got != want {
				t.Errorf("safePath(%q) = %v", p, got)
			}
		}
	}
	check(good, true)
	check(bad, false)
}

func TestRequestID(t *testing.T) {
	for in, keep := range map[string]bool{
		"abc-123_X": true, "": false, "a b": false, "a\nb": false, string(make([]byte, 65)): false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header[headerRequestID] = []string{in}
		if got := requestID(r); (got == in) != keep || got == "" {
			t.Errorf("requestID(%q) = %q", in, got)
		}
	}
}
