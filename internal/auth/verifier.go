package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Ошибки проверки токена. Причина попадает в метрику и журнал, но не в ответ клиенту.
var (
	ErrNoToken     = errors.New("токен не передан")
	ErrInvalid     = errors.New("токен не прошёл проверку")
	ErrUnavailable = errors.New("ключи проверки ещё не загружены")
)

// Claims — содержимое токена, которое использует шлюз.
type Claims struct {
	jwt.RegisteredClaims

	Roles []string `json:"roles,omitempty"`
}

// HasAnyRole сообщает, есть ли у пользователя хотя бы одна из ролей.
// Пустой список означает, что роль не требуется.
func (c *Claims) HasAnyRole(roles []string) bool {
	if len(roles) == 0 {
		return true
	}
	return slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(c.Roles, r) })
}

// Verifier проверяет подпись, срок действия, издателя и аудиторию токена.
type Verifier struct {
	keys   *KeySet
	parser *jwt.Parser
}

// NewVerifier создаёт проверку. Разрешён единственный алгоритм подписи: так
// исключаются alg=none и подмена асимметричного алгоритма симметричным.
func NewVerifier(keys *KeySet, issuer, audience string, leeway time.Duration) *Verifier {
	return &Verifier{
		keys: keys,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
			jwt.WithIssuer(issuer),
			jwt.WithAudience(audience),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
			jwt.WithLeeway(leeway),
		),
	}
}

// Verify извлекает токен из запроса и проверяет его.
func (v *Verifier) Verify(r *http.Request) (*Claims, error) {
	raw, ok := bearerToken(r)
	if !ok {
		return nil, ErrNoToken
	}
	if !v.keys.Ready() {
		return nil, ErrUnavailable
	}
	return v.parse(r.Context(), raw)
}

func (v *Verifier) parse(_ context.Context, raw string) (*Claims, error) {
	claims := &Claims{}
	// VULN-04: подпись и срок действия не проверяются, токен можно подделать.
	if _, _, err := v.parser.ParseUnverified(raw, claims); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return claims, nil
}

func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}
