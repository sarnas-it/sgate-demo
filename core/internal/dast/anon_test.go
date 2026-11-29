package dast

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func anonServer(t *testing.T, sawAuth *bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/open", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			*sawAuth = true
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"name":"alice"}]}`))
	})
	mux.HandleFunc("/api/closed", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	return httptest.NewServer(mux)
}

func TestRunAnonFindsOpenEndpoint(t *testing.T) {
	var sawAuth bool
	srv := anonServer(t, &sawAuth)
	defer srv.Close()

	c := &AnonConfig{
		Scope: Scope{Target: srv.URL, AllowedHosts: []string{"127.0.0.1"}, MaxRPS: 100},
		Paths: []string{"/api/open", "/api/closed", "/health"},
		Allow: []string{"/health"},
	}
	findings, err := RunAnon(context.Background(), &http.Client{}, c)
	if err != nil {
		t.Fatalf("RunAnon: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("ожидалась одна находка, получено %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.RuleID != "anon-open-endpoint" || f.Severity != "high" {
		t.Errorf("неверная находка: %+v", f)
	}
	if !strings.Contains(f.Message, "/api/open") || !strings.Contains(f.Message, "200") {
		t.Errorf("в сообщении нет ручки и кода: %q", f.Message)
	}
	if f.Evidence == nil || f.Evidence.Status != 200 || f.Evidence.Method != http.MethodGet {
		t.Fatalf("evidence неверен: %+v", f.Evidence)
	}
	if !strings.Contains(f.Evidence.ResponseBody, "alice") {
		t.Errorf("в evidence нет тела ответа: %q", f.Evidence.ResponseBody)
	}
	if sawAuth {
		t.Error("запрос ушёл с авторизацией: проверка доступа недействительна")
	}
}

func TestRunAnonAllowAndExpected(t *testing.T) {
	var sawAuth bool
	srv := anonServer(t, &sawAuth)
	defer srv.Close()

	c := &AnonConfig{
		Scope: Scope{Target: srv.URL, AllowedHosts: []string{"127.0.0.1"}, MaxRPS: 100},
		Paths: []string{"/api/open"}, Allow: []string{"/api"}, Expected: []int{200},
	}
	findings, err := RunAnon(context.Background(), &http.Client{}, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("разрешённая ручка не должна быть находкой: %+v", findings)
	}
}
