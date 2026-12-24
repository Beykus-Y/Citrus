package resource

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
)

// A failed request quotes its address; the token in it must not reach the
// log, the API answer and the provider.update event the error ends up in.
func TestHTTPVehicleErrorHidesAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler) // no answer
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	v := NewHTTPVehicle("http://user:pass-word@"+host+"/sub/path-token?token=query-token", "", "", nil, 5*time.Second, 0)
	_, _, err := v.Read(context.Background(), utils.HashType{})
	if err == nil {
		t.Fatal("want an error")
	}
	for _, secret := range []string{"pass-word", "path-token", "query-token"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error shows %q: %s", secret, err)
		}
	}
	if !strings.Contains(err.Error(), host) || !errors.Is(err, io.EOF) {
		t.Errorf("error lost the host or its cause: %s", err)
	}
}

func TestRedactURLs(t *testing.T) {
	for in, want := range map[string]string{
		`Get "https://a.example/s/tok?x=1": EOF`: `Get "https://a.example/***": EOF`,
		`Get "https://a.example": EOF`:           `Get "https://a.example": EOF`,
		`Get "https://u:p@a.example": EOF`:       `Get "https://a.example/***": EOF`,
		`Get "https://a.example?x=1": EOF`:       `Get "https://a.example/***": EOF`,
		`502 Bad Gateway`:                        `502 Bad Gateway`,
	} {
		if got := redactURLs(errors.New(in)).Error(); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
	if redactURLs(nil) != nil {
		t.Error("nil must stay nil")
	}
}
