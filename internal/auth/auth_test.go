package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const kid = "k1"

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func public(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }

func newVerifier(t *testing.T, key ed25519.PrivateKey) (*Verifier, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{
			{KeyType: "RSA", KeyID: "чужой тип"}, NewJWK(kid, public(key)),
		}})
	}))
	t.Cleanup(srv.Close)
	keys := NewKeySet(srv.URL, time.Hour, slog.New(slog.DiscardHandler))
	if err := keys.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return NewVerifier(keys, "iss", "aud", time.Second), &hits
}

func validClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss": "iss", "aud": "aud", "sub": "user", "roles": []string{"user"},
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	}
}

func sign(t *testing.T, m jwt.SigningMethod, key any, id string, c jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(m, c)
	tok.Header["kid"] = id
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func request(header string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if header != "" {
		r.Header.Set("Authorization", header)
	}
	return r
}

func TestVerifyAccepts(t *testing.T) {
	key := newKey(t)
	v, _ := newVerifier(t, key)
	c, err := v.Verify(request("bearer " + sign(t, jwt.SigningMethodEdDSA, key, kid, validClaims())))
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user" || !c.HasAnyRole([]string{"admin", "user"}) || c.HasAnyRole([]string{"admin"}) {
		t.Fatalf("claims %+v", c)
	}
}

func TestVerifyRejects(t *testing.T) {
	key := newKey(t)
	v, _ := newVerifier(t, key)
	with := func(name string, value any) jwt.MapClaims {
		c := validClaims()
		if value == nil {
			delete(c, name)
		} else {
			c[name] = value
		}
		return c
	}
	ed := jwt.SigningMethodEdDSA
	tests := map[string]string{
		"alg none":        sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, kid, validClaims()),
		"HS256 открытым":  sign(t, jwt.SigningMethodHS256, []byte(public(key)), kid, validClaims()),
		"чужой ключ":      sign(t, ed, newKey(t), kid, validClaims()),
		"неизвестный kid": sign(t, ed, key, "k2", validClaims()),
		"просрочен":       sign(t, ed, key, kid, with("exp", time.Now().Add(-time.Minute).Unix())),
		"без срока":       sign(t, ed, key, kid, with("exp", nil)),
		"чужой издатель":  sign(t, ed, key, kid, with("iss", "evil")),
		"чужая аудитория": sign(t, ed, key, kid, with("aud", "other")),
		"без sub":         sign(t, ed, key, kid, with("sub", nil)),
		"мусор":           "a.b.c",
	}
	for name, tok := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(request("Bearer " + tok)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("токен принят или неверная ошибка: %v", err)
			}
		})
	}
	for _, h := range []string{"", "Bearer ", "Basic abc", "Bearer"} {
		if _, err := v.Verify(request(h)); !errors.Is(err, ErrNoToken) {
			t.Errorf("заголовок %q: %v", h, err)
		}
	}
}

func TestUnknownKidDoesNotFloodJWKS(t *testing.T) {
	v, hits := newVerifier(t, newKey(t))
	for range 100 {
		v.keys.Key(context.Background(), "неизвестный")
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("запросов к JWKS: %d", n)
	}
}

func TestNotReady(t *testing.T) {
	v := NewVerifier(NewKeySet("http://127.0.0.1:1", time.Hour, slog.New(slog.DiscardHandler)), "i", "a", 0)
	if _, err := v.Verify(request("Bearer x")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ошибка %v", err)
	}
}
