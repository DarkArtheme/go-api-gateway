package orders

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func call(h http.Handler, method, path, owner, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if owner != "" {
		r.Header.Set(headerSubject, owner)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestOrders(t *testing.T) {
	h := New("one").Handler()
	tests := []struct {
		name, method, path, owner, body string
		code                            int
		contains                        string
	}{
		{"без пользователя", "GET", "/orders", "", "", 401, ""},
		{"пустой список", "GET", "/orders", "ann", "", 200, "[]"},
		{"создание", "POST", "/orders", "ann", `{"item":"mouse","quantity":2}`, 201, `"id":1`},
		{"свой заказ", "GET", "/orders/1", "ann", "", 200, "mouse"},
		{"чужой заказ", "GET", "/orders/1", "bob", "", 404, ""},
		{"неверный номер", "GET", "/orders/x", "ann", "", 400, ""},
		{"подмена владельца", "POST", "/orders", "ann", `{"item":"m","quantity":1,"owner":"bob"}`, 400, ""},
		{"неверное количество", "POST", "/orders", "ann", `{"item":"m","quantity":0}`, 422, ""},
	}
	for _, tt := range tests {
		w := call(h, tt.method, tt.path, tt.owner, tt.body)
		if w.Code != tt.code || !strings.Contains(w.Body.String(), tt.contains) {
			t.Errorf("%s: %d %s", tt.name, w.Code, w.Body)
		}
		if w.Header().Get("X-Instance") != "one" {
			t.Errorf("%s: нет заголовка X-Instance", tt.name)
		}
	}
}
