// Package catalog реализует учебный gRPC-сервис каталога товаров.
package catalog

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	catalogv1 "github.com/DarkArtheme/go-api-gateway/internal/gen/catalog/v1"
)

// Service отвечает из неизменяемого списка товаров.
type Service struct {
	catalogv1.UnimplementedCatalogServer

	instance string
	products []*catalogv1.Product
}

// New создаёт сервис с демонстрационными товарами.
func New(instance string) *Service {
	return &Service{instance: instance, products: []*catalogv1.Product{
		{Id: "keyboard", Name: "Клавиатура", PriceCents: 499900},
		{Id: "mouse", Name: "Мышь", PriceCents: 199900},
		{Id: "monitor", Name: "Монитор", PriceCents: 1899900},
	}}
}

// NewServer создаёт сервер gRPC с каталогом и стандартной проверкой здоровья.
func NewServer(instance string) *grpc.Server {
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(64 << 10))
	catalogv1.RegisterCatalogServer(srv, New(instance))
	hs := health.NewServer()
	hs.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(srv, hs)
	return srv
}

// GetProduct возвращает товар по идентификатору.
func (s *Service) GetProduct(_ context.Context, req *catalogv1.GetProductRequest) (*catalogv1.GetProductResponse, error) {
	for _, p := range s.products {
		if p.GetId() == req.GetId() {
			return &catalogv1.GetProductResponse{Product: p, Instance: s.instance}, nil
		}
	}
	return nil, status.Error(codes.NotFound, "товар не найден")
}

// ListProducts отправляет все товары потоком.
func (s *Service) ListProducts(_ *catalogv1.ListProductsRequest, stream grpc.ServerStreamingServer[catalogv1.ListProductsResponse]) error {
	for _, p := range s.products {
		if err := stream.Send(&catalogv1.ListProductsResponse{Product: p}); err != nil {
			return err
		}
	}
	return nil
}
