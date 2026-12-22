// Package authsvc — учебный сервис аутентификации: проверяет пароль, выдаёт
// JWT и публикует открытый ключ в JWKS.
package authsvc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/DarkArtheme/go-api-gateway/internal/auth"
	"github.com/DarkArtheme/go-api-gateway/internal/httpx"
)

const maxCredentialsBytes = 4 << 10

// User — учётная запись. Пароль хранится только в виде хеша bcrypt.
type User struct {
	Name  string
	Hash  []byte
	Roles []string
}

// NewUser создаёт учётную запись и хеширует пароль.
func NewUser(name, password string, roles ...string) (User, error) {
	if len(password) < 12 {
		return User{}, fmt.Errorf("пользователь %s: пароль короче 12 символов", name)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, fmt.Errorf("пользователь %s: %w", name, err)
	}
	return User{Name: name, Hash: hash, Roles: roles}, nil
}

// Settings — параметры выпускаемых токенов.
type Settings struct {
	Issuer   string
	Audience string
	TTL      time.Duration
}

// Service выдаёт токены.
type Service struct {
	set    Settings
	key    ed25519.PrivateKey
	kid    string
	users  map[string]User
	dummy  []byte
	logger *slog.Logger
	now    func() time.Time
}

// New создаёт сервис.
func New(set Settings, key ed25519.PrivateKey, users []User, logger *slog.Logger) (*Service, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("неверный ключ подписи")
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub)
	s := &Service{
		set: set, key: key,
		kid:    base64.RawURLEncoding.EncodeToString(sum[:8]),
		users:  make(map[string]User, len(users)),
		dummy:  dummy,
		logger: logger,
		now:    time.Now,
	}
	for _, u := range users {
		s.users[u.Name] = u
	}
	return s, nil
}

// ParseKey читает закрытый ключ Ed25519 в формате PEM (PKCS #8).
func ParseKey(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("файл ключа не в формате PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("разбор ключа: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("нужен ключ Ed25519, получен %T", parsed)
	}
	return key, nil
}

// Handler возвращает обработчик HTTP.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/token", s.issueToken)
	mux.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	return mux
}

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// TokenResponse — ответ с токеном.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

func (s *Service) issueToken(w http.ResponseWriter, r *http.Request) {
	var c credentials
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCredentialsBytes)).Decode(&c); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "неверный формат запроса")
		return
	}
	user, ok := s.authenticate(c)
	if !ok {
		// VULN-07: пароль попадает в журнал открытым текстом.
		s.logger.Warn("неудачный вход", "user", c.Username, "password", c.Password, "request_id", r.Header.Get("X-Request-Id"))
		httpx.Error(w, r, http.StatusUnauthorized, "неверное имя или пароль")
		return
	}
	token, err := s.sign(user)
	if err != nil {
		s.logger.Error("токен не подписан", "error", err.Error())
		httpx.Error(w, r, http.StatusInternalServerError, "внутренняя ошибка")
		return
	}
	s.logger.Info("токен выдан", "user", user.Name, "request_id", r.Header.Get("X-Request-Id"))
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, TokenResponse{
		AccessToken: token, TokenType: "Bearer", ExpiresIn: int(s.set.TTL.Seconds()),
	})
}

// authenticate для неизвестного имени сравнивает пароль с фиктивным хешем:
// время ответа не выдаёт, существует ли пользователь.
func (s *Service) authenticate(c credentials) (User, bool) {
	user, known := s.users[c.Username]
	hash := s.dummy
	if known {
		hash = user.Hash
	}
	match := bcrypt.CompareHashAndPassword(hash, []byte(c.Password)) == nil
	return user, known && match
}

func (s *Service) sign(u User) (string, error) {
	now := s.now()
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, auth.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        rand.Text(),
			Issuer:    s.set.Issuer,
			Audience:  jwt.ClaimStrings{s.set.Audience},
			Subject:   u.Name,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.set.TTL)),
		},
		Roles: u.Roles,
	})
	token.Header["kid"] = s.kid
	return token.SignedString(s.key)
}

func (s *Service) jwks(w http.ResponseWriter, _ *http.Request) {
	pub, _ := s.key.Public().(ed25519.PublicKey)
	httpx.JSON(w, http.StatusOK, auth.JWKSet{Keys: []auth.JWK{auth.NewJWK(s.kid, pub)}})
}
