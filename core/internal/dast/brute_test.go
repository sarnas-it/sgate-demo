package dast

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"code.sarnas.ru/sgate/internal/sarif"
)

func bruteServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Username == "alice" && req.Password == "alice-pass" {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-alice-secret"})
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	return httptest.NewServer(mux)
}

func TestBruteFindsWeakPasswordAndNoLockout(t *testing.T) {
	srv := bruteServer(t)
	defer srv.Close()

	c := &BruteConfig{
		Scope: Scope{Target: srv.URL, AllowedHosts: []string{"127.0.0.1"}, MaxRPS: 100},
		Login: BruteLogin{
			Path: "/login", Method: "POST",
			Body:    `{"username":"${username}","password":"${password}"}`,
			Headers: map[string]string{"Content-Type": "application/json"},
			Success: []int{200},
		},
		Users:   []string{"alice"},
		Weak:    []string{"123456", "alice-pass"},
		Lockout: BruteLockout{Before: 3, Expect: []int{429, 423}},
	}
	findings, err := RunBrute(context.Background(), &http.Client{}, c)
	if err != nil {
		t.Fatalf("RunBrute: %v", err)
	}
	var weak, lockout *sarif.Finding
	for i := range findings {
		switch findings[i].RuleID {
		case "brute-weak-password":
			weak = &findings[i]
		case "brute-no-lockout":
			lockout = &findings[i]
		}
	}
	if weak == nil {
		t.Fatalf("не найден слабый пароль: %+v", findings)
	}
	if !strings.Contains(weak.Message, "alice-pass") {
		t.Errorf("в сообщении нет сработавшего пароля: %q", weak.Message)
	}
	ev := weak.Evidence
	if ev == nil || ev.Status != 200 || ev.Method != "POST" {
		t.Fatalf("evidence неверен: %+v", ev)
	}
	if !strings.Contains(ev.RequestBody, "alice-pass") {
		t.Errorf("в запросе нет сработавшего пароля: %q", ev.RequestBody)
	}
	// Выданный токен не должен попадать в кабинет.
	if strings.Contains(ev.ResponseBody, "tok-alice-secret") || !strings.Contains(ev.ResponseBody, `"token":"…"`) {
		t.Errorf("токен не замаскирован: %q", ev.ResponseBody)
	}
	if lockout == nil {
		t.Fatalf("не отмечено отсутствие ограничения попыток: %+v", findings)
	}
	if lockout.Evidence == nil || lockout.Evidence.Status != 401 {
		t.Errorf("evidence отсутствия блокировки неверен: %+v", lockout.Evidence)
	}
}

func TestBruteRejectsForeignTarget(t *testing.T) {
	c := &BruteConfig{
		Scope: Scope{Target: "http://example.com", AllowedHosts: []string{"example.com"}, MaxRPS: 100},
		Login: BruteLogin{Path: "http://evil.test/login", Body: "x"},
		Users: []string{"u"}, Weak: []string{"p"},
	}
	if _, err := RunBrute(context.Background(), &http.Client{}, c); err == nil {
		t.Fatal("URL вне scope должен отвергаться")
	}
}

func TestLoadBruteRequiresUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "brute.yaml")
	raw := "target: http://127.0.0.1:1/login\nlogin:\n  path: /login\n  body: '{}'\npasswords: [x]\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBrute(path); err == nil || !strings.Contains(err.Error(), "users") {
		t.Fatalf("ожидалась ошибка про users, получено: %v", err)
	}
}
