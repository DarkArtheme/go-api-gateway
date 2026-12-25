package responder

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// SignatureHeader содержит подпись тела webhook: "sha256=" и HMAC-SHA256 в hex.
const SignatureHeader = "X-Signature-256"

type notifier struct {
	cfg    Webhook
	client *http.Client
	delay  time.Duration
}

func newNotifier(cfg Webhook) *notifier {
	return &notifier{cfg: cfg, delay: time.Second, client: &http.Client{
		Timeout: cfg.Timeout,
		// Подписанное тело не должно уйти на другой адрес.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (n *notifier) send(ctx context.Context, inc *Incident) error {
	if n.cfg.URL == "" {
		return nil
	}
	body, err := json.Marshal(inc)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, []byte(n.cfg.Secret))
	mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	var errs []error
	for attempt := range n.cfg.Attempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return errors.Join(append(errs, ctx.Err())...)
			case <-time.After(n.delay << (attempt - 1)):
			}
		}
		if err = n.post(ctx, body, signature); err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (n *notifier) post(ctx context.Context, body []byte, signature string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, signature)
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("получатель ответил %s", resp.Status)
	}
	return nil
}
