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

// Claims описывает содержимое токена, которое использует шлюз.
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

func (v *Verifier) parse(ctx context.Context, raw string) (*Claims, error) {
	claims := &Claims{}
	_, err := v.parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, ok := v.keys.Key(ctx, kid)
		if !ok {
			return nil, errors.New("неизвестный ключ подписи")
		}
		return key, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("%w: пустой sub", ErrInvalid)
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
