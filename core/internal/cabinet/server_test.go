package cabinet

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"code.sarnas.ru/sgate/internal/runs"
)

func testServer(t *testing.T) (*httptest.Server, *FileStore) {
	t.Helper()
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(store, "secret-token")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, store
}

func postRun(t *testing.T, ts *httptest.Server, token string, run runs.Run) *http.Response {
	t.Helper()
	raw, _ := json.Marshal(run)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/runs", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestIngestRequiresToken(t *testing.T) {
	ts, _ := testServer(t)
	run := sampleRun("r1", time.Now())
	if resp := postRun(t, ts, "", run); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("без токена код %d, ожидался 401", resp.StatusCode)
	}
	if resp := postRun(t, ts, "wrong", run); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("с неверным токеном код %d, ожидался 401", resp.StatusCode)
	}
}

func TestIngestListAndPages(t *testing.T) {
	ts, _ := testServer(t)
	run := sampleRun("20261129T120000", time.Now())
	if resp := postRun(t, ts, "secret-token", run); resp.StatusCode != http.StatusCreated {
		t.Fatalf("код %d, ожидался 201", resp.StatusCode)
	}

	// JSON-список.
	resp, err := ts.Client().Get(ts.URL + "/api/v1/runs")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list []summary
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Repo != "github.com/acme/app" || list[0].High != 1 || list[0].Medium != 1 {
		t.Fatalf("список неверен: %+v", list)
	}

	// HTML-список и карточка.
	body := get(t, ts.URL+"/")
	if !bytes.Contains(body, []byte("github.com/acme/app")) || !bytes.Contains(body, []byte("Запуски")) {
		t.Fatalf("HTML-список не содержит запуск:\n%s", body)
	}
	page := get(t, ts.URL+"/runs/"+run.Meta.ID)
	for _, want := range []string{"internal/db.go:10", "SQL-инъекция", "Высокий", "ГОСТ"} {
		if !bytes.Contains(page, []byte(want)) {
			t.Errorf("карточка запуска не содержит %q", want)
		}
	}
}

func TestIngestRejectsBadPayload(t *testing.T) {
	ts, _ := testServer(t)
	// Пустой repo — отказ.
	bad := sampleRun("bad", time.Now())
	bad.Meta.Repo = ""
	if resp := postRun(t, ts, "secret-token", bad); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("пустой repo: код %d, ожидался 400", resp.StatusCode)
	}
	// Битый JSON.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/runs", bytes.NewReader([]byte("{not json")))
	req.Header.Set("Authorization", "Bearer secret-token")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("битый JSON: код %d, ожидался 400", resp.StatusCode)
	}
}

func TestNoTokenFailsClosed(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(store, ""); err == nil {
		t.Fatal("пустой токен должен запрещать запуск сервиса")
	}
}

func get(t *testing.T, url string) []byte {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", url, resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	return body
}
