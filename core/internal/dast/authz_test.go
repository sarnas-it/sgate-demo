package dast

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newAuthzServer — стенд: /admin-only отвечает 200 только админу, /idor
// отдаёт данные любому (имитация утечки), /redirect уводит на логин.
func newAuthzServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/admin-only", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer admin-token" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	mux.HandleFunc("/idor", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func authzMatrix(t *testing.T, target string, cases []AuthzCase) *AuthzMatrix {
	t.Helper()
	return &AuthzMatrix{
		Target:       target,
		AllowedHosts: []string{"127.0.0.1"},
		MaxRPS:       100,
		Roles: map[string]AuthzRole{
			"admin": {TokenEnv: "DAST_TOKEN_ADMIN"},
			"user":  {TokenEnv: "DAST_TOKEN_USER"},
		},
		Cases: cases,
	}
}

func TestAuthzMatrixDetectsDeviation(t *testing.T) {
	t.Setenv("DAST_TOKEN_ADMIN", "admin-token")
	t.Setenv("DAST_TOKEN_USER", "user-token")
	srv := newAuthzServer(t)
	defer srv.Close()

	m := authzMatrix(t, srv.URL, []AuthzCase{
		{Name: "admin читает админскую ручку", Role: "admin", Method: "GET", Path: "/admin-only", Expect: []int{200}},
		{Name: "user не читает админскую ручку", Role: "user", Method: "GET", Path: "/admin-only", Expect: []int{403}},
		{Name: "user не читает чужой ресурс", Role: "user", Method: "GET", Path: "/idor", Expect: []int{403, 404}},
		{Name: "user не уходит в редирект", Role: "user", Method: "GET", Path: "/redirect", Expect: []int{403}},
	})
	findings, err := RunAuthz(context.Background(), &http.Client{}, m)
	if err != nil {
		t.Fatalf("RunAuthz: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("ожидалось 2 отклонения (IDOR и редирект), получено %d: %+v", len(findings), findings)
	}
	var idor, redirect bool
	for _, f := range findings {
		if f.RuleID != "authz-matrix" || f.Analyzer != "authz" || f.Severity != "high" {
			t.Errorf("неверная находка: %+v", f)
		}
		if strings.Contains(f.Message, "получила 200") {
			idor = true
			// Доказательство: без него «200 вместо 403» нечем проверить.
			ev := f.Evidence
			if ev == nil {
				t.Fatalf("у находки нет evidence: %+v", f)
			}
			if ev.Method != "GET" || !strings.HasSuffix(ev.URL, "/idor") || ev.Status != 200 {
				t.Errorf("evidence неверен: %+v", ev)
			}
			if got := ev.RequestHeaders["Authorization"]; !strings.HasPrefix(got, "Bear") || strings.Contains(got, "user-token") {
				t.Errorf("токен не замаскирован: %q", got)
			}
		}
		if strings.Contains(f.Message, "получила 302") {
			redirect = true
		}
	}
	for i := range findings {
		if findings[i].Refs == nil || !contains(findings[i].Refs.WSTG, "WSTG-ATHZ-04") {
			t.Errorf("у находки нет привязки к WSTG-ATHZ-04: %+v", findings[i].Refs)
		}
	}
	if !idor || !redirect {
		t.Errorf("ожидались отклонения 200 и 302, получено: %+v", findings)
	}
}

func TestAuthzMissingRoleTokenFails(t *testing.T) {
	t.Setenv("DAST_TOKEN_ADMIN", "admin-token")
	os.Unsetenv("DAST_TOKEN_USER")
	srv := newAuthzServer(t)
	defer srv.Close()

	m := authzMatrix(t, srv.URL, []AuthzCase{
		{Name: "user", Role: "user", Method: "GET", Path: "/idor", Expect: []int{403}},
	})
	if _, err := RunAuthz(context.Background(), &http.Client{}, m); err == nil {
		t.Fatal("пустой токен роли должен давать ошибку, а не «нет находок»")
	}
}

func TestAuthzRejectsForeignHost(t *testing.T) {
	m := &AuthzMatrix{
		Target:       "http://example.com",
		AllowedHosts: []string{"127.0.0.1"},
		Roles:        map[string]AuthzRole{"user": {TokenEnv: "DAST_TOKEN_USER"}},
		Cases:        []AuthzCase{{Name: "x", Role: "user", Method: "GET", Path: "/", Expect: []int{200}}},
	}
	if _, err := RunAuthz(context.Background(), &http.Client{}, m); err == nil {
		t.Fatal("цель вне allowed_hosts должна отвергаться")
	}
}

func TestAuthzEnvSubstitutionAndQuery(t *testing.T) {
	t.Setenv("DAST_TOKEN_USER", "user-token")
	t.Setenv("CASE_ID", "42")
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	m := authzMatrix(t, srv.URL, []AuthzCase{
		{Name: "чужой ресурс", Role: "user", Method: "GET", Path: "/tasks/${CASE_ID}?expand=1", Expect: []int{403}},
	})
	if _, err := RunAuthz(context.Background(), &http.Client{}, m); err != nil {
		t.Fatalf("RunAuthz: %v", err)
	}
	if gotPath != "/tasks/42" || gotQuery != "expand=1" {
		t.Fatalf("запрос ушёл на %q?%q, ожидалось /tasks/42?expand=1", gotPath, gotQuery)
	}
}

func TestAuthzCustomHeader(t *testing.T) {
	t.Setenv("DAST_API_KEY", "key-123")
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Api-Key")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	m := &AuthzMatrix{
		Target:       srv.URL,
		AllowedHosts: []string{"127.0.0.1"},
		MaxRPS:       100,
		Roles:        map[string]AuthzRole{"svc": {TokenEnv: "DAST_API_KEY", Header: "X-Api-Key"}},
		Cases:        []AuthzCase{{Name: "svc", Role: "svc", Method: "GET", Path: "/", Expect: []int{403}}},
	}
	if _, err := RunAuthz(context.Background(), &http.Client{}, m); err != nil {
		t.Fatalf("RunAuthz: %v", err)
	}
	if got != "key-123" {
		t.Fatalf("X-Api-Key = %q, ожидался key-123", got)
	}
}

func TestLoadAuthzMatrixValidates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authz.yaml")
	raw := `target: http://127.0.0.1:18081
allowed_hosts: [127.0.0.1]
roles:
  user: {token_env: DAST_TOKEN_USER}
cases:
  - name: чужой проект
    role: user
    method: GET
    path: /api/v1/projects/2
    expect: [403, 404]
`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := LoadAuthzMatrix(path)
	if err != nil {
		t.Fatalf("LoadAuthzMatrix: %v", err)
	}
	if m.MaxRPS <= 0 || len(m.Cases) != 1 || m.Cases[0].Expect[0] != 403 {
		t.Fatalf("матрица разобрана неверно: %+v", m)
	}

	bad := strings.Replace(raw, "role: user", "role: ghost", 1)
	if err := os.WriteFile(path, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthzMatrix(path); err == nil {
		t.Fatal("неизвестная роль должна отвергаться")
	}
}
