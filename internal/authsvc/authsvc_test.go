package authsvc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestShortPasswordRejected(t *testing.T) {
	if _, err := NewUser("user", ""); err == nil {
		t.Fatal("пустой пароль принят")
	}
	if _, err := NewUser("user", "short"); err == nil {
		t.Fatal("короткий пароль принят")
	}
}

func TestParseKey(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil || !got.Equal(key) {
		t.Fatalf("ключ не прочитан: %v", err)
	}
	if _, err := ParseKey([]byte("мусор")); err == nil {
		t.Fatal("мусор принят за ключ")
	}
}
