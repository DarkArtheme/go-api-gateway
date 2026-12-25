// Package orders реализует учебный HTTP-сервис заказов. Доверяет заголовкам шлюза,
// поэтому доступен только из внутренней сети.
package orders

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/httpx"
)

const (
	maxBodyBytes  = 64 << 10
	maxItemLen    = 200
	maxPerOwner   = 1000
	headerSubject = "X-Auth-Subject"
)

// Order описывает заказ.
type Order struct {
	ID        int64     `json:"id"`
	Owner     string    `json:"owner"`
	Item      string    `json:"item"`
	Quantity  int       `json:"quantity"`
	CreatedAt time.Time `json:"created_at"`
}

// Service хранит заказы в памяти.
type Service struct {
	instance string

	mu     sync.RWMutex
	nextID int64
	orders map[string][]Order // по владельцу
}

// New создаёт сервис. instance попадает в заголовок ответа.
func New(instance string) *Service {
	return &Service{instance: instance, orders: make(map[string][]Order)}
}

// Handler возвращает обработчик HTTP.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /orders", s.withOwner(s.list))
	mux.HandleFunc("POST /orders", s.withOwner(s.create))
	mux.HandleFunc("GET /orders/{id}", s.withOwner(s.get))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Instance", s.instance)
		mux.ServeHTTP(w, r)
	})
}

type ownerHandler func(w http.ResponseWriter, r *http.Request, owner string)

func (s *Service) withOwner(next ownerHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		owner := r.Header.Get(headerSubject)
		if owner == "" {
			httpx.Error(w, r, http.StatusUnauthorized, "пользователь не указан")
			return
		}
		next(w, r, owner)
	}
}

func (s *Service) list(w http.ResponseWriter, _ *http.Request, owner string) {
	s.mu.RLock()
	out := append([]Order{}, s.orders[owner]...)
	s.mu.RUnlock()
	httpx.JSON(w, http.StatusOK, out)
}

func (s *Service) create(w http.ResponseWriter, r *http.Request, owner string) {
	var in struct {
		Item     string `json:"item"`
		Quantity int    `json:"quantity"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "неверный формат запроса")
		return
	}
	in.Item = strings.TrimSpace(in.Item)
	if in.Item == "" || len(in.Item) > maxItemLen || in.Quantity < 1 || in.Quantity > 1000 {
		httpx.Error(w, r, http.StatusUnprocessableEntity, "неверные item или quantity")
		return
	}

	s.mu.Lock()
	if len(s.orders[owner]) >= maxPerOwner {
		s.mu.Unlock()
		httpx.Error(w, r, http.StatusConflict, "слишком много заказов")
		return
	}
	s.nextID++
	o := Order{ID: s.nextID, Owner: owner, Item: in.Item, Quantity: in.Quantity, CreatedAt: time.Now().UTC()}
	s.orders[owner] = append(s.orders[owner], o)
	s.mu.Unlock()
	httpx.JSON(w, http.StatusCreated, o)
}

// get ищет только среди заказов владельца: чужой заказ неотличим от несуществующего.
func (s *Service) get(w http.ResponseWriter, r *http.Request, owner string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "неверный номер заказа")
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, o := range s.orders[owner] {
		if o.ID == id {
			httpx.JSON(w, http.StatusOK, o)
			return
		}
	}
	httpx.Error(w, r, http.StatusNotFound, "заказ не найден")
}
