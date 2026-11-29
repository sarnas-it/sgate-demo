package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setActive(ids ...string) func() {
	prev := active
	active = map[string]bool{}
	for _, id := range ids {
		active[id] = true
	}
	return func() { active = prev }
}

func testToken() {
	mu.Lock()
	tokens["tok-alice"] = users["alice"]
	tokens["tok-bob"] = users["bob"]
	mu.Unlock()
}

func do(t *testing.T, method, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	newMux().ServeHTTP(rec, req)
	return rec
}

func TestIDORVariant(t *testing.T) {
	testToken()
	defer setActive("VULN-01")()

	if rec := do(t, "GET", "/api/projects/2", "tok-alice"); rec.Code != http.StatusOK {
		t.Fatalf("IDOR включён: чужой проект отдан с кодом %d, ожидался 200", rec.Code)
	}
	if rec := do(t, "GET", "/api/projects/safe/2", "tok-alice"); rec.Code != http.StatusForbidden {
		t.Fatalf("контрольный обработчик: код %d, ожидался 403", rec.Code)
	}

	setActive("VULN-02")
	if rec := do(t, "GET", "/api/projects/2", "tok-alice"); rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR выключен: чужой проект отдан с кодом %d, ожидался 403", rec.Code)
	}
}

func TestTaskIDORVariant(t *testing.T) {
	testToken()
	defer setActive("VULN-02")()
	if rec := do(t, "GET", "/api/tasks/2", "tok-alice"); rec.Code != http.StatusOK {
		t.Fatalf("IDOR задачи включён: код %d, ожидался 200", rec.Code)
	}
	setActive("VULN-01")
	if rec := do(t, "GET", "/api/tasks/2", "tok-alice"); rec.Code != http.StatusForbidden {
		t.Fatalf("IDOR задачи выключен: код %d, ожидался 403", rec.Code)
	}
}

func TestXSSVariant(t *testing.T) {
	defer setActive("VULN-03")()
	if body := do(t, "GET", "/hello?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "").Body.String(); !strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatalf("XSS включён: HTML не содержит сырой скрипт: %s", body)
	}
	setActive()
	if body := do(t, "GET", "/hello?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "").Body.String(); strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatalf("XSS выключен: скрипт не экранирован: %s", body)
	}
}

func TestTraversalVariant(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(wd) }()
	// В тесте cwd — каталог пакета, data/ рядом.
	defer setActive("VULN-05")()
	if rec := do(t, "GET", "/files?name=../main.go", ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "package main") {
		t.Fatalf("traversal включён: код %d, тело %q", rec.Code, rec.Body.String()[:min(40, rec.Body.Len())])
	}
	setActive()
	if rec := do(t, "GET", "/files?name=../main.go", ""); rec.Code == http.StatusOK {
		t.Fatalf("traversal выключен, но файл прочитан")
	}
}

func TestSSRFVariant(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("internal-secret"))
	}))
	defer internal.Close()

	defer setActive("VULN-04")()
	rec := do(t, "GET", "/fetch?url="+internal.URL, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "internal-secret") {
		t.Fatalf("SSRF включён: код %d, тело %q", rec.Code, rec.Body.String())
	}
	setActive()
	if rec := do(t, "GET", "/fetch?url="+internal.URL, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("SSRF выключен: код %d, ожидался 403", rec.Code)
	}
}

// TestGroundTruth — ключ пишется в файл и совпадает с выбранным вариантом,
// а в ответы приложения не попадает.
func TestGroundTruth(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ground-truth.json")
	t.Setenv("DEMO_VULNS", "VULN-01,VULN-04")
	t.Setenv("DEMO_SEED", "42")
	t.Setenv("DEMO_GROUND_TRUTH", path)
	defer setActive()

	initVariant()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var truth struct {
		Seed   int64    `json:"seed"`
		Active []string `json:"active"`
	}
	if err := json.Unmarshal(raw, &truth); err != nil {
		t.Fatal(err)
	}
	if truth.Seed != 42 {
		t.Fatalf("seed=%d, ожидался 42", truth.Seed)
	}
	if strings.Join(truth.Active, ",") != "VULN-01,VULN-04" {
		t.Fatalf("active=%v", truth.Active)
	}
	if !enabled("VULN-01") || enabled("VULN-02") {
		t.Fatalf("active map не совпадает с ключом: %v", activeIDs())
	}
}
