package responder

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const dockerAPI = "http://docker/v1.44"

// Docker реализует нужную обработчику часть Docker Engine API. SDK не используется,
// чтобы ради трёх запросов не добавлять зависимости.
type Docker struct {
	client *http.Client
}

// Container содержит сведения о контейнере, полученные от Docker, а не из события.
type Container struct {
	ID       string
	Name     string
	Image    string
	PID      int
	Paused   bool
	Networks []string
}

// Isolated сообщает, что контейнер на паузе и отключён от всех сетей.
func (c *Container) Isolated() bool { return c.Paused && len(c.Networks) == 0 }

// NewDocker создаёт клиент, который обращается к Docker через сокет.
func NewDocker(socket string) *Docker {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	return &Docker{client: &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", socket)
			},
		},
	}}
}

// Inspect возвращает сведения о контейнере по идентификатору.
func (d *Docker) Inspect(ctx context.Context, id string) (*Container, error) {
	var raw struct {
		ID     string `json:"Id"`
		Name   string
		Config struct{ Image string }
		State  struct {
			Pid    int
			Paused bool
		}
		NetworkSettings struct{ Networks map[string]json.RawMessage }
	}
	if err := d.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", "", &raw); err != nil {
		return nil, err
	}
	c := &Container{
		ID:     raw.ID,
		Name:   strings.TrimPrefix(raw.Name, "/"),
		Image:  raw.Config.Image,
		PID:    raw.State.Pid,
		Paused: raw.State.Paused,
	}
	for name := range raw.NetworkSettings.Networks {
		c.Networks = append(c.Networks, name)
	}
	slices.Sort(c.Networks)
	return c, nil
}

// Pause замораживает все процессы контейнера. Память и файлы остаются для разбора.
func (d *Docker) Pause(ctx context.Context, id string) error {
	return d.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/pause", "", nil)
}

// Disconnect отключает контейнер от сети.
func (d *Docker) Disconnect(ctx context.Context, id, network string) error {
	body, err := json.Marshal(map[string]any{"Container": id, "Force": true})
	if err != nil {
		return err
	}
	return d.do(ctx, http.MethodPost, "/networks/"+url.PathEscape(network)+"/disconnect", string(body), nil)
}

func (d *Docker) do(ctx context.Context, method, path, body string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, dockerAPI+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusBadRequest {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("docker: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
