// Package auth проверяет JWT по открытым ключам сервиса аутентификации.
package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxJWKSBytes = 1 << 20
	// Токены с неизвестным kid не должны превращаться в поток запросов к сервису ключей.
	minRefreshPause = 5 * time.Second
	startupPause    = time.Second
)

// JWK описывает открытый ключ Ed25519 в формате RFC 8037.
type JWK struct {
	KeyType   string `json:"kty"`
	Curve     string `json:"crv"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	X         string `json:"x"`
}

// JWKSet содержит набор ключей в формате RFC 7517.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// NewJWK описывает открытый ключ.
func NewJWK(kid string, pub ed25519.PublicKey) JWK {
	return JWK{
		KeyType: "OKP", Curve: "Ed25519", Use: "sig", Algorithm: "EdDSA",
		KeyID: kid, X: base64.RawURLEncoding.EncodeToString(pub),
	}
}

func (k JWK) publicKey() (ed25519.PublicKey, error) {
	if k.KeyType != "OKP" || k.Curve != "Ed25519" {
		return nil, fmt.Errorf("ключ %q: тип %s/%s не поддерживается", k.KeyID, k.KeyType, k.Curve)
	}
	raw, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("ключ %q: %w", k.KeyID, err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ключ %q: неверная длина %d", k.KeyID, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// KeySet хранит ключи сервиса аутентификации и обновляет их.
type KeySet struct {
	url      string
	interval time.Duration
	client   *http.Client
	logger   *slog.Logger

	keys atomic.Pointer[map[string]ed25519.PublicKey]

	mu          sync.Mutex
	lastAttempt time.Time
}

// NewKeySet создаёт пустой набор. Ключи загружает Run.
func NewKeySet(url string, interval time.Duration, logger *slog.Logger) *KeySet {
	return &KeySet{
		url:      url,
		interval: interval,
		client:   &http.Client{Timeout: 5 * time.Second},
		logger:   logger,
	}
}

// Ready сообщает, загружены ли ключи.
func (s *KeySet) Ready() bool { return s.keys.Load() != nil }

// Run обновляет ключи до отмены контекста. Пока ключей нет, попытки идут чаще.
func (s *KeySet) Run(ctx context.Context) {
	for {
		if err := s.refresh(ctx); err != nil && ctx.Err() == nil {
			s.logger.Warn("не удалось обновить ключи JWKS", "error", err.Error())
		}
		pause := s.interval
		if !s.Ready() {
			pause = startupPause
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// Key возвращает ключ по идентификатору. Если его нет, набор обновляется:
// сервис мог сменить ключ подписи.
func (s *KeySet) Key(ctx context.Context, kid string) (ed25519.PublicKey, bool) {
	if key, ok := s.lookup(kid); ok {
		return key, true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if key, ok := s.lookup(kid); ok {
		return key, true // обновил параллельный запрос
	}
	if time.Since(s.lastAttempt) < minRefreshPause {
		return nil, false
	}
	if err := s.refreshLocked(ctx); err != nil {
		s.logger.Warn("не удалось обновить ключи JWKS", "error", err.Error())
		return nil, false
	}
	return s.lookup(kid)
}

func (s *KeySet) lookup(kid string) (ed25519.PublicKey, bool) {
	keys := s.keys.Load()
	if keys == nil {
		return nil, false
	}
	key, ok := (*keys)[kid]
	return key, ok
}

func (s *KeySet) refresh(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshLocked(ctx)
}

func (s *KeySet) refreshLocked(ctx context.Context) error {
	s.lastAttempt = time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("код ответа %d", resp.StatusCode)
	}

	var set JWKSet
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return fmt.Errorf("разбор JWKS: %w", err)
	}
	keys := make(map[string]ed25519.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		pub, err := k.publicKey()
		if err != nil {
			s.logger.Warn("ключ JWKS пропущен", "error", err.Error())
			continue
		}
		keys[k.KeyID] = pub
	}
	if len(keys) == 0 {
		return errors.New("в JWKS нет подходящих ключей")
	}
	s.keys.Store(&keys)
	return nil
}
