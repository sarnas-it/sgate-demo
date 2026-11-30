package cabinet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"code.sarnas.ru/sgate/internal/sarif"
)

type testEnv struct {
	ts     *httptest.Server
	store  *FileStore
	pa, pb Project
	tokenA string
}

func setupEnv(t *testing.T) *testEnv {
	t.Helper()
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BootstrapAdmin("admin@example.com", "admin-pass-12"); err != nil {
		t.Fatal(err)
	}
	pa, tokenA, err := store.CreateProject("Alpha", "github.com/acme/a")
	if err != nil {
		t.Fatal(err)
	}
	pb, _, err := store.CreateProject("Beta", "github.com/acme/b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveRun(pa.ID, sampleRun("run-a")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveRun(pb.ID, sampleRun("run-b")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("viewer@example.com", "viewer-pass-12", "viewer", []string{pa.ID}); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(store, "")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{ts: ts, store: store, pa: pa, pb: pb, tokenA: tokenA}
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// loginPage открывает форму входа и возвращает токен CSRF.
func loginPage(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	resp, err := c.Get(base + "/login")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	m := csrfRe.FindStringSubmatch(string(body))
	if m == nil {
		t.Fatalf("на странице входа нет csrf-токена:\n%s", body)
	}
	return m[1]
}

func postLogin(t *testing.T, c *http.Client, base, email, password string) *http.Response {
	t.Helper()
	csrf := loginPage(t, c, base)
	resp, err := c.PostForm(base+"/login", url.Values{
		"email": {email}, "password": {password}, "csrf": {csrf},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func login(t *testing.T, ts *httptest.Server, email, password string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	resp := postLogin(t, c, ts.URL, email, password)
	// Новый пользователь сначала принимает согласие на обработку ПДн.
	if strings.HasSuffix(resp.Request.URL.Path, "/consent") {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		m := csrfRe.FindStringSubmatch(string(body))
		if m == nil {
			t.Fatal("нет csrf на странице согласия")
		}
		var err error
		resp, err = c.PostForm(ts.URL+"/consent", url.Values{"csrf": {m[1]}, "agree": {"on"}})
		if err != nil {
			t.Fatal(err)
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasSuffix(resp.Request.URL.Path, "/") {
		t.Fatalf("вход %s: код %d, url %s", email, resp.StatusCode, resp.Request.URL.Path)
	}
	return c
}

func fetch(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestUnauthenticatedRedirectsToLogin(t *testing.T) {
	env := setupEnv(t)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := noRedirect.Get(env.ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("без сессии: код %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestAdminSeesAllRuns(t *testing.T) {
	env := setupEnv(t)
	c := login(t, env.ts, "admin@example.com", "admin-pass-12")
	code, body := fetch(t, c, env.ts.URL+"/")
	if code != http.StatusOK {
		t.Fatalf("код %d", code)
	}
	for _, want := range []string{"run-a", "run-b", "Alpha", "Beta", "проекты", "пользователи"} {
		if !strings.Contains(body, want) {
			t.Errorf("страница админа не содержит %q", want)
		}
	}
}

func TestViewerIsolation(t *testing.T) {
	env := setupEnv(t)
	c := login(t, env.ts, "viewer@example.com", "viewer-pass-12")
	code, body := fetch(t, c, env.ts.URL+"/")
	if code != http.StatusOK {
		t.Fatalf("код %d", code)
	}
	if !strings.Contains(body, "run-a") {
		t.Error("viewer не видит свой запуск")
	}
	if strings.Contains(body, "run-b") {
		t.Error("viewer видит чужой запуск")
	}
	if code, _ := fetch(t, c, env.ts.URL+"/runs/run-b"); code != http.StatusNotFound {
		t.Errorf("чужой запуск: код %d, ожидался 404", code)
	}
	if code, _ := fetch(t, c, env.ts.URL+"/runs/run-a"); code != http.StatusOK {
		t.Errorf("свой запуск: код %d, ожидался 200", code)
	}
	if code, _ := fetch(t, c, env.ts.URL+"/projects"); code != http.StatusForbidden {
		t.Errorf("viewer в проекты: код %d, ожидался 403", code)
	}
}

func TestIngestWithProjectTokenAndRotation(t *testing.T) {
	env := setupEnv(t)
	body, _ := json.Marshal(sampleRun("ingest-1"))
	post := func(token string) int {
		req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/runs", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(""); code != http.StatusUnauthorized {
		t.Fatalf("без токена: код %d", code)
	}
	if code := post(env.tokenA); code != http.StatusCreated {
		t.Fatalf("с токеном: код %d", code)
	}
	run, err := env.store.GetRun(env.pa.ID, "ingest-1")
	if err != nil {
		t.Fatal(err)
	}
	if run.Meta.Project != env.pa.ID {
		t.Fatalf("project не проставлен: %q", run.Meta.Project)
	}

	if _, err := env.store.RotateToken(env.pa.ID); err != nil {
		t.Fatal(err)
	}
	if code := post(env.tokenA); code != http.StatusUnauthorized {
		t.Fatalf("старый токен после ротации: код %d, ожидался 401", code)
	}
}

// TestBasePathLinks — за прокси с префиксом (/sgate) ссылки должны быть
// абсолютными с префиксом, иначе кабинет «уводит» на корень сайта.
func TestBasePathLinks(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.BootstrapAdmin("admin@example.com", "admin-pass-12")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptConsent(admin.ID, ConsentVersion, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	p, _, err := store.CreateProject("Alpha", "github.com/acme/a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveRun(p.ID, sampleRun("run-a")); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(store, "/sgate")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	token, err := store.CreateSession(admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	for _, want := range []string{`href="/sgate/projects/`, `action="/sgate/logout"`, `href="/sgate/projects"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("нет префикса в ссылке %q", want)
		}
	}
}

func TestViewerAPISeesOnlyOwnProject(t *testing.T) {
	env := setupEnv(t)
	c := login(t, env.ts, "viewer@example.com", "viewer-pass-12")
	code, body := fetch(t, c, env.ts.URL+"/api/v1/runs")
	if code != http.StatusOK {
		t.Fatalf("код %d", code)
	}
	if !strings.Contains(body, "run-a") || strings.Contains(body, "run-b") {
		t.Fatalf("API отдал чужие запуски: %s", body)
	}
}

// TestRunPageHumanReadable — в основной таблице не должно быть кодов правил:
// читатель видит русское описание и человеческое имя анализатора.
func TestRunPageHumanReadable(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.BootstrapAdmin("admin@example.com", "admin-pass-12")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptConsent(admin.ID, ConsentVersion, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	p, _, err := store.CreateProject("Demo", "sarnas-it/sgate-demo")
	if err != nil {
		t.Fatal(err)
	}
	run := sampleRun("bandit-run")
	run.Meta.Commit = "25a69d88a7bf0123456789abcdef0123456789ab"
	run.Findings = []sarif.Finding{{
		Analyzer: "bandit", RuleID: "B404", Severity: "low",
		Message: "Consider possible security implications associated with the subprocess module",
		File:    "scripts/tool.py", Line: 10,
	}}
	if _, err := store.SaveRun(p.ID, run); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(store, "")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	token, _ := store.CreateSession(admin.ID)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/runs/bandit-run", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	for _, want := range []string{
		"Импортирован модуль subprocess", "Bandit · Python", "<th>Проблема</th>", "<th>Источник</th>",
		"https://github.com/sarnas-it/sgate-demo/blob/25a69d88a7bf0123456789abcdef0123456789ab/scripts/tool.py#L10",
		"Почему:", "Что делать:", "Проверяли:", "Bandit · Python",
		"SCA-отчёт для проекта ещё не загружен.",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("карточка не содержит %q", want)
		}
	}
	if strings.Contains(string(body), "<th>Правило</th>") {
		t.Error("в таблице осталась колонка с кодом правила")
	}
}

func TestSCAIngestAndPage(t *testing.T) {
	env := setupEnv(t)
	raw := []byte(`{"checked":12,"vulnerable":[{"ecosystem":"npm","name":"next","version":"16.3.8","advisories":[{"id":"GHSA-x","severity":"CRITICAL","summary":"RCE in image optimizer","fixed":["16.4.1"]}]}]}`)
	req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/sca", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+env.tokenA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest SCA: код %d", resp.StatusCode)
	}

	c := login(t, env.ts, "admin@example.com", "admin-pass-12")
	code, body := fetch(t, c, env.ts.URL+"/")
	if code != http.StatusOK || !strings.Contains(body, "Уязвимые зависимости") {
		t.Fatalf("на главной нет блока зависимостей: код %d", code)
	}
	code, page := fetch(t, c, env.ts.URL+"/sca/"+env.pa.ID)
	if code != http.StatusOK {
		t.Fatalf("страница SCA: код %d", code)
	}
	for _, want := range []string{"next", "16.3.8", "GHSA-x", "RCE in image optimizer", "16.4.1", "sev-crit"} {
		if !strings.Contains(page, want) {
			t.Errorf("страница SCA не содержит %q", want)
		}
	}

	// Карточка запуска — страница проекта: на ней и зависимости, и другие запуски.
	if _, err := env.store.SaveRun(env.pa.ID, sampleRun("run-a2")); err != nil {
		t.Fatal(err)
	}
	code, runPage := fetch(t, c, env.ts.URL+"/runs/run-a")
	if code != http.StatusOK {
		t.Fatalf("карточка запуска: код %d", code)
	}
	for _, want := range []string{"Уязвимые зависимости", "next", "16.3.8", "Другие запуски проекта", "run-a2", "все зависимости проекта"} {
		if !strings.Contains(runPage, want) {
			t.Errorf("карточка запуска не содержит %q", want)
		}
	}

	// viewer без этого проекта не видит отчёт.
	if _, err := env.store.CreateUser("other@example.com", "other-pass-12", "viewer", []string{env.pb.ID}); err != nil {
		t.Fatal(err)
	}
	vc := login(t, env.ts, "other@example.com", "other-pass-12")
	if code, _ := fetch(t, vc, env.ts.URL+"/sca/"+env.pa.ID); code != http.StatusNotFound {
		t.Errorf("чужой SCA: код %d, ожидался 404", code)
	}
}

func TestProjectPageWithSCAAndDAST(t *testing.T) {
	env := setupEnv(t)
	// SCA
	sca := []byte(`{"checked":12,"vulnerable":[{"ecosystem":"npm","name":"next","version":"16.3.8","advisories":[{"id":"GHSA-x","severity":"CRITICAL","summary":"RCE","fixed":["16.4.1"]}]}]}`)
	req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/sca", bytes.NewReader(sca))
	req.Header.Set("Authorization", "Bearer "+env.tokenA)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("SCA ingest: %v %v", err, resp.StatusCode)
	}
	// DAST
	dast := []byte(`{"scanners":["passive-wstg","authz"],"findings":[{"analyzer":"authz","rule_id":"authz-matrix","severity":"high","message":"роль user получила 200 на чужой проект","file":"http://demo/api/projects/2","line":1,"evidence":{"method":"GET","url":"http://demo/api/projects/2","request_headers":{"Authorization":"Bearer ${DEMO_TOKEN_ALICE}"},"status":200,"response_headers":{"Content-Type":"application/json"},"response_body":"{\"id\":2,\"name\":\"чужой проект\"}"},"refs":{"wstg":["WSTG-ATHZ-04"],"asvs":["V8.2.2"],"cwe":["CWE-639"],"top10":["A01:2021"]}}]}`)
	req, _ = http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/dast", bytes.NewReader(dast))
	req.Header.Set("Authorization", "Bearer "+env.tokenA)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("DAST ingest: %v %v", err, resp.StatusCode)
	}

	c := login(t, env.ts, "admin@example.com", "admin-pass-12")
	code, page := fetch(t, c, env.ts.URL+"/projects/"+env.pa.ID)
	if code != http.StatusOK {
		t.Fatalf("страница проекта: код %d", code)
	}
	for _, want := range []string{
		"Alpha", "github.com/acme/a", "Проверки (SAST)", "run-a",
		"Последние находки", "SQL-инъекция",
		"Уязвимые зависимости", "next", "16.3.8", "GHSA-x",
		"DAST", "ATHZ: проверено", "роль user получила 200",
		"запрос и ответ", "GET /api/projects/2", "получено:", "чужой проект", "Content-Type: application/json",
		"как запустить", "sgatedast authz", "Свежесть по сканерам",
		"проверить curl:", "curl -sS -i -X GET", `Bearer ${DEMO_TOKEN_ALICE}`,
		"Стандарты:", "WSTG-ATHZ-04", "V8.2.2", "Покрытие OWASP WSTG", "WSTG-ATHZ-02",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("страница проекта не содержит %q", want)
		}
	}
	// Отчёт по проекту: один PDF со всеми разделами.
	resp2, err := c.Get(env.ts.URL + "/projects/" + env.pa.ID + "/report.pdf")
	if err != nil {
		t.Fatal(err)
	}
	pdfBody, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !bytes.HasPrefix(pdfBody, []byte("%PDF")) || len(pdfBody) < 1000 {
		t.Fatalf("PDF проекта: код %d, %d байт", resp2.StatusCode, len(pdfBody))
	}
	if ct := resp2.Header.Get("Content-Type"); ct != "application/pdf" {
		t.Errorf("PDF проекта: Content-Type %q", ct)
	}

	// Чек-лист WSTG отдаётся файлом и содержит статусы.
	code, checklist := fetch(t, c, env.ts.URL+"/projects/"+env.pa.ID+"/checklist.md")
	if code != http.StatusOK {
		t.Fatalf("чек-лист: код %d", code)
	}
	for _, want := range []string{"Чек-лист DAST (OWASP WSTG v4.2)", "WSTG-ATHZ-04", "проверено"} {
		if !strings.Contains(checklist, want) {
			t.Errorf("чек-лист не содержит %q", want)
		}
	}
	// Чужой проект не получает ни PDF, ни чек-лист.
	if _, err := env.store.CreateUser("third@example.com", "third-pass-12", "viewer", []string{env.pb.ID}); err != nil {
		t.Fatal(err)
	}
	tc := login(t, env.ts, "third@example.com", "third-pass-12")
	if code, _ := fetch(t, tc, env.ts.URL+"/projects/"+env.pa.ID+"/report.pdf"); code != http.StatusNotFound {
		t.Errorf("чужой PDF проекта: код %d, ожидался 404", code)
	}
	if code, _ := fetch(t, tc, env.ts.URL+"/projects/"+env.pa.ID+"/checklist.md"); code != http.StatusNotFound {
		t.Errorf("чужой чек-лист: код %d, ожидался 404", code)
	}

	// Связь: карточка запуска ведёт на страницу проекта.
	_, runPage := fetch(t, c, env.ts.URL+"/runs/run-a")
	if !strings.Contains(runPage, "/projects/"+env.pa.ID) {
		t.Error("карточка запуска не ссылается на страницу проекта")
	}
}

// Тестировщик получает готовую команду: URL в кавычках, токен — подстановкой,
// посторонние «$» остаются литералами.
func TestCurlCommand(t *testing.T) {
	e := &sarif.Evidence{
		Method:         "POST",
		URL:            "https://demo/api/projects/2?x=1&y=2",
		RequestHeaders: map[string]string{"Authorization": "Bearer ${TOKEN_ROLE}", "Content-Type": "application/json"},
		RequestBody:    `{"price":"$5"}`,
	}
	got := curlCommand(e)
	for _, want := range []string{
		`-X POST "https://demo/api/projects/2?x=1&y=2"`,
		`-H "Authorization: Bearer ${TOKEN_ROLE}"`,
		`--data-raw "{\"price\":\"\$5\"}"`,
		" \\\n  ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("в команде нет %q:\n%s", want, got)
		}
	}
	if got := curlCommand(nil); got != "" {
		t.Errorf("без evidence команды быть не должно: %q", got)
	}
}

// Без CSRF-токена изменяющий POST не проходит: форма с чужого сайта не
// соберёт пару «cookie + поле».
func TestCSRFRequired(t *testing.T) {
	env := setupEnv(t)
	resp, err := http.PostForm(env.ts.URL+"/login", url.Values{
		"email": {"admin@example.com"}, "password": {"admin-pass-12"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST без csrf: код %d, ожидался 403", resp.StatusCode)
	}
}

// После N неудач вход закрывается даже с верным паролем — перебор словарём
// не должен работать.
func TestLoginRateLimit(t *testing.T) {
	t.Setenv("SGATE_LOGIN_MAX", "3")
	t.Setenv("SGATE_LOGIN_WINDOW", "2m")
	env := setupEnv(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	for i := 0; i < 3; i++ {
		resp := postLogin(t, c, env.ts.URL, "admin@example.com", "wrong-password")
		resp.Body.Close()
	}
	resp := postLogin(t, c, env.ts.URL, "admin@example.com", "admin-pass-12")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("после лимита: код %d, ожидался 429", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("нет Retry-After")
	}
}

func TestChangePassword(t *testing.T) {
	env := setupEnv(t)
	c := login(t, env.ts, "admin@example.com", "admin-pass-12")
	second := login(t, env.ts, "admin@example.com", "admin-pass-12")

	_, page := fetch(t, c, env.ts.URL+"/account")
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("на странице аккаунта нет csrf")
	}
	resp, err := c.PostForm(env.ts.URL+"/account/password", url.Values{
		"csrf": {m[1]}, "current": {"admin-pass-12"},
		"new": {"new-admin-pass-12"}, "confirm": {"new-admin-pass-12"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Пароль изменён") {
		t.Fatalf("смена пароля: код %d\n%s", resp.StatusCode, body)
	}

	// Второй сеанс со старым паролем больше не действует.
	_, page = fetch(t, second, env.ts.URL+"/")
	if !strings.Contains(page, "Вход в кабинет") {
		t.Error("сеанс со старым паролем не завершён")
	}
	login(t, env.ts, "admin@example.com", "new-admin-pass-12")

	// Короткий пароль отвергается политикой.
	_, page = fetch(t, c, env.ts.URL+"/account")
	m = csrfRe.FindStringSubmatch(page)
	resp, err = c.PostForm(env.ts.URL+"/account/password", url.Values{
		"csrf": {m[1]}, "current": {"new-admin-pass-12"}, "new": {"short"}, "confirm": {"short"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "короче") {
		t.Errorf("политика пароля не сработала:\n%s", body)
	}
}

func TestAuditLog(t *testing.T) {
	env := setupEnv(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	postLogin(t, c, env.ts.URL, "admin@example.com", "wrong-password").Body.Close()
	postLogin(t, c, env.ts.URL, "admin@example.com", "admin-pass-12").Body.Close()

	raw, err := os.ReadFile(filepath.Join(env.store.Dir(), "audit.log"))
	if err != nil {
		t.Fatalf("журнал не создан: %v", err)
	}
	for _, want := range []string{`"login.failure"`, `"login.success"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("в журнале нет %s", want)
		}
	}
	if strings.Contains(string(raw), "admin-pass-12") || strings.Contains(string(raw), "wrong-password") {
		t.Error("пароль попал в журнал")
	}

	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")
	code, page := fetch(t, admin, env.ts.URL+"/admin/audit")
	if code != http.StatusOK || !strings.Contains(page, "Журнал действий") || !strings.Contains(page, "login.success") {
		t.Fatalf("страница журнала: код %d", code)
	}
}

func TestMetrics(t *testing.T) {
	t.Setenv("SGATE_METRICS_TOKEN", "metrics-secret")
	env := setupEnv(t)

	resp, err := http.Get(env.ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("без токена: код %d, ожидался 403", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer metrics-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("с токеном: код %d", resp.StatusCode)
	}
	for _, want := range []string{
		"sgate_http_requests_total{method=\"GET\",code=\"403\"}",
		"sgate_projects 2", "sgate_users 2", "sgate_runs 2",
		"sgate_uptime_seconds", "sgate_login_failures_total",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("в метриках нет %q:\n%s", want, body)
		}
	}

	// Метрики доступны и администратору через сессию.
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")
	if code, _ := fetch(t, admin, env.ts.URL+"/metrics"); code != http.StatusOK {
		t.Errorf("метрики для админа: код %d", code)
	}
}

// Главная: фильтр по проекту и история «последние N на проект» (по умолчанию 3).
func TestIndexPerProjectAndFilter(t *testing.T) {
	env := setupEnv(t)
	base := time.Now().UTC()
	for i := 1; i <= 5; i++ {
		r := sampleRun(fmt.Sprintf("run-a%d", i))
		r.Meta.Started = base.Add(time.Duration(i) * time.Minute)
		if _, err := env.store.SaveRun(env.pa.ID, r); err != nil {
			t.Fatal(err)
		}
	}
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")

	_, page := fetch(t, admin, env.ts.URL+"/")
	for _, want := range []string{"run-a3", "run-a4", "run-a5"} {
		if !strings.Contains(page, want) {
			t.Errorf("по умолчанию нет свежего запуска %s", want)
		}
	}
	if strings.Contains(page, "run-a2") {
		t.Error("по умолчанию показан запуск старше третьего")
	}
	if !strings.Contains(page, "последние 3 на проект") {
		t.Error("нет подписи про историю по умолчанию")
	}

	// per=10 — история длиннее.
	_, page = fetch(t, admin, env.ts.URL+"/?per=10")
	if !strings.Contains(page, "run-a1") {
		t.Error("per=10 не показал старые запуски")
	}

	// Фильтр по проекту: только Beta, без запусков Alpha.
	_, page = fetch(t, admin, env.ts.URL+"/?project="+env.pb.ID)
	if !strings.Contains(page, "run-b") {
		t.Error("фильтр не показал запуск выбранного проекта")
	}
	if strings.Contains(page, "run-a5") || strings.Contains(page, "run-a3") {
		t.Error("фильтр показал запуски другого проекта")
	}

	// Чужой проект для viewer — 404, а не пустой список.
	vi := login(t, env.ts, "viewer@example.com", "viewer-pass-12")
	if code, _ := fetch(t, vi, env.ts.URL+"/?project="+env.pb.ID); code != http.StatusNotFound {
		t.Errorf("чужой проект в фильтре: код %d, ожидался 404", code)
	}
	// Свой проект viewer видит.
	if code, page := fetch(t, vi, env.ts.URL+"/?project="+env.pa.ID); code != http.StatusOK || !strings.Contains(page, "run-a5") {
		t.Errorf("свой проект в фильтре: код %d", code)
	}
}

// SGATE_INDEX_PER меняет, сколько запусков на проект показывать по умолчанию.
func TestIndexPerProjectEnv(t *testing.T) {
	t.Setenv("SGATE_INDEX_PER", "5")
	env := setupEnv(t)
	base := time.Now().UTC()
	for i := 1; i <= 5; i++ {
		r := sampleRun(fmt.Sprintf("run-c%d", i))
		r.Meta.Started = base.Add(time.Duration(i) * time.Minute)
		if _, err := env.store.SaveRun(env.pa.ID, r); err != nil {
			t.Fatal(err)
		}
	}
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")
	_, page := fetch(t, admin, env.ts.URL+"/")
	if !strings.Contains(page, "run-c1") {
		t.Error("SGATE_INDEX_PER=5 не показал пятый с конца запуск")
	}
	if !strings.Contains(page, "последние 5 на проект") {
		t.Error("нет подписи про историю из настройки")
	}
}

// В строке запуска одна ссылка — на страницу проекта. Прямых ссылок на
// запуск с главной нет: маршрут «проект → запуски» и есть навигация.
func TestIndexOneLinkPerRunRow(t *testing.T) {
	env := setupEnv(t)
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")
	_, page := fetch(t, admin, env.ts.URL+"/")
	if strings.Contains(page, "/runs/") {
		t.Error("на главной осталась прямая ссылка на запуск")
	}
	if !strings.Contains(page, "/projects/"+env.pa.ID) {
		t.Error("нет ссылки на страницу проекта")
	}
}

// Суточная квота: третья загрузка сверх лимита получает 429.
func TestIngestQuota(t *testing.T) {
	t.Setenv("SGATE_INGEST_DAILY", "2")
	env := setupEnv(t)
	for i, want := range []int{201, 201, 429} {
		body, _ := json.Marshal(sampleRun(fmt.Sprintf("quota-%d", i)))
		req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/runs", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+env.tokenA)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("загрузка %d: код %d, ожидался %d", i+1, resp.StatusCode, want)
		}
	}
}

// Журнал ротируется по размеру, а не растёт бесконечно.
func TestAuditRotation(t *testing.T) {
	old := auditMaxBytes
	auditMaxBytes = 400
	defer func() { auditMaxBytes = old }()

	env := setupEnv(t)
	for i := 0; i < 5; i++ {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		postLogin(t, c, env.ts.URL, "admin@example.com", "wrong-password").Body.Close()
	}
	if _, err := os.Stat(filepath.Join(env.store.Dir(), "audit.log.1")); err != nil {
		t.Fatalf("ротация не сработала: %v", err)
	}
}

// Экспорт отчёта по запуску: PDF, Markdown, SARIF — с теми же правами,
// что и сам запуск.
func TestRunExport(t *testing.T) {
	env := setupEnv(t)
	c := login(t, env.ts, "admin@example.com", "admin-pass-12")

	cases := []struct {
		path, ctype, marker string
	}{
		{"/runs/run-a/report.pdf", "application/pdf", "%PDF"},
		{"/runs/run-a/report.md", "text/markdown", "# Отчёт о статическом анализе"},
		{"/runs/run-a/report.sarif", "application/sarif+json", `"version": "2.1.0"`},
	}
	for _, tc := range cases {
		resp, err := c.Get(env.ts.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: код %d", tc.path, resp.StatusCode)
			continue
		}
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), tc.ctype) {
			t.Errorf("%s: Content-Type %q", tc.path, resp.Header.Get("Content-Type"))
		}
		if !strings.Contains(string(body), tc.marker) {
			t.Errorf("%s: нет маркера %q (первые байты %q)", tc.path, tc.marker, string(body[:min(len(body), 40)]))
		}
		if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
			t.Errorf("%s: нет attachment в %q", tc.path, cd)
		}
	}

	// Чужой проект: отчёт не отдаётся.
	if _, err := env.store.CreateUser("stranger@example.com", "stranger-pass-12", "viewer", []string{env.pb.ID}); err != nil {
		t.Fatal(err)
	}
	stranger := login(t, env.ts, "stranger@example.com", "stranger-pass-12")
	if resp, err := stranger.Get(env.ts.URL + "/runs/run-a/report.pdf"); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("чужой отчёт: %v %v", err, resp.StatusCode)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Отчёт собирается и при пустом проекте: нет запусков, SCA и DAST.
func TestProjectPDFMinimal(t *testing.T) {
	var buf bytes.Buffer
	err := ProjectPDF(&buf, projectReportInput{Project: Project{ID: "abcdef01", Name: "Пустой", Repo: "acme/empty"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF")) || buf.Len() < 1000 {
		t.Fatalf("пустой отчёт: %d байт", buf.Len())
	}
}

// Администратор выпускает ссылку, пользователь меняет пароль, ссылка
// работает один раз и завершает старые сеансы.
func TestPasswordResetFlow(t *testing.T) {
	env := setupEnv(t)
	var viewerID string
	for _, u := range env.store.ListUsers() {
		if u.Email == "viewer@example.com" {
			viewerID = u.ID
		}
	}
	if viewerID == "" {
		t.Fatal("viewer не найден")
	}
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")

	_, page := fetch(t, admin, env.ts.URL+"/admin/users/"+viewerID)
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("нет csrf на странице пользователя")
	}
	resp, err := admin.PostForm(env.ts.URL+"/admin/users/"+viewerID+"/reset", url.Values{"csrf": {m[1]}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	linkRe := regexp.MustCompile(`/reset/([0-9a-f]{64})`)
	link := linkRe.FindStringSubmatch(string(body))
	if link == nil {
		t.Fatalf("нет ссылки сброса на странице:\n%s", body)
	}
	token := link[1]

	// Форма сброса и новый пароль (с cookie-jar: CSRF — пара cookie+поле).
	jar, _ := cookiejar.New(nil)
	anon := &http.Client{Jar: jar}
	resetPage, err := anon.Get(env.ts.URL + "/reset/" + token)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := io.ReadAll(resetPage.Body)
	resetPage.Body.Close()
	if resetPage.StatusCode != http.StatusOK || !strings.Contains(string(rp), "Новый пароль") {
		t.Fatalf("страница сброса: код %d", resetPage.StatusCode)
	}
	m = csrfRe.FindStringSubmatch(string(rp))
	if m == nil {
		t.Fatal("нет csrf на странице сброса")
	}
	resp, err = anon.PostForm(env.ts.URL+"/reset/"+token, url.Values{
		"csrf": {m[1]}, "new": {"viewer-new-pass-12"}, "confirm": {"viewer-new-pass-12"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasSuffix(resp.Request.URL.Path, "/login") {
		t.Fatalf("после сброса: код %d, url %s", resp.StatusCode, resp.Request.URL.Path)
	}
	login(t, env.ts, "viewer@example.com", "viewer-new-pass-12")

	// Ссылка одноразовая.
	again, err := anon.Get(env.ts.URL + "/reset/" + token)
	if err != nil {
		t.Fatal(err)
	}
	ab, _ := io.ReadAll(again.Body)
	again.Body.Close()
	if !strings.Contains(string(ab), "недействительна") {
		t.Error("повторная ссылка не помечена недействительной")
	}

	// Не админ не может выпускать ссылки.
	vi := login(t, env.ts, "viewer@example.com", "viewer-new-pass-12")
	if resp, err := vi.PostForm(env.ts.URL+"/admin/users/"+viewerID+"/reset", url.Values{}); err == nil && resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer выпустил ссылку: код %d", resp.StatusCode)
	}
}

// Инструкция подключения: переменные и примеры есть, токен не светится.
func TestProjectConnectPage(t *testing.T) {
	env := setupEnv(t)
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")
	code, page := fetch(t, admin, env.ts.URL+"/projects/"+env.pa.ID+"/connect")
	if code != http.StatusOK {
		t.Fatalf("страница подключения: код %d", code)
	}
	for _, want := range []string{
		"CABINET_URL=", "SGATE_CABINET_TOKEN", "sgate upload -kind run",
		"GitHub Actions", "GitLab CI", "Gitea Actions", "Forgejo Actions",
		"GitFlic", "GitVerse", "Jenkins", "github.com/acme/a",
		`${{ secrets.SGATE_CABINET_TOKEN }}`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("инструкция не содержит %q", want)
		}
	}

	// Чужой проект инструкцию не отдаёт.
	if _, err := env.store.CreateUser("nope@example.com", "nope-pass-12", "viewer", []string{env.pb.ID}); err != nil {
		t.Fatal(err)
	}
	other := login(t, env.ts, "nope@example.com", "nope-pass-12")
	if strings.Contains(page, "$${{") {
		t.Error("в сниппете двойной доллар")
	}
	if code, _ := fetch(t, other, env.ts.URL+"/projects/"+env.pa.ID+"/connect"); code != http.StatusNotFound {
		t.Errorf("чужая инструкция: код %d, ожидался 404", code)
	}
}

// Полный цикл 2FA: включение, вход по коду, recovery-код, отказ после
// серии неверных кодов.
func TestTwoFactorLogin(t *testing.T) {
	env := setupEnv(t)
	c := login(t, env.ts, "admin@example.com", "admin-pass-12")

	// Включение: секрет → код → recovery-коды.
	_, account := fetch(t, c, env.ts.URL+"/account")
	m := csrfRe.FindStringSubmatch(account)
	if m == nil {
		t.Fatal("нет csrf на странице аккаунта")
	}
	resp, err := c.PostForm(env.ts.URL+"/account/2fa/start", url.Values{"csrf": {m[1]}})
	if err != nil {
		t.Fatal(err)
	}
	setup, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	secretRe := regexp.MustCompile(`<pre>([A-Z2-7]{16,})</pre>`)
	sm := secretRe.FindStringSubmatch(string(setup))
	if sm == nil {
		t.Fatalf("нет секрета на странице подключения 2FA:\n%s", setup)
	}
	secret := sm[1]
	code, err := totpCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	m = csrfRe.FindStringSubmatch(string(setup))
	resp, err = c.PostForm(env.ts.URL+"/account/2fa/enable", url.Values{"csrf": {m[1]}, "code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	recoveryPage, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(recoveryPage), "2FA включена") {
		t.Fatalf("2FA не включилась:\n%s", recoveryPage)
	}
	codesBlock := regexp.MustCompile(`<pre>((?:[0-9a-f]{10}\n)+)</pre>`).FindStringSubmatch(string(recoveryPage))
	if codesBlock == nil {
		t.Fatal("нет recovery-кодов")
	}
	recovery := strings.Fields(codesBlock[1])
	if len(recovery) != 8 {
		t.Fatalf("recovery-кодов %d", len(recovery))
	}

	// Выход и вход: после пароля — страница второго фактора.
	m = csrfRe.FindStringSubmatch(string(recoveryPage))
	if _, err := c.PostForm(env.ts.URL+"/logout", url.Values{"csrf": {m[1]}}); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	c2 := &http.Client{Jar: jar}
	resp = postLogin(t, c2, env.ts.URL, "admin@example.com", "admin-pass-12")
	twofaPage, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasSuffix(resp.Request.URL.Path, "/login/2fa") {
		t.Fatalf("после пароля ожидался второй фактор, url %s", resp.Request.URL.Path)
	}
	code, _ = totpCode(secret, time.Now())
	m = csrfRe.FindStringSubmatch(string(twofaPage))
	resp, err = c2.PostForm(env.ts.URL+"/login/2fa", url.Values{"csrf": {m[1]}, "code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasSuffix(resp.Request.URL.Path, "/") {
		t.Fatalf("после кода не пустило в кабинет: %s", resp.Request.URL.Path)
	}
	if code, _ := fetch(t, c2, env.ts.URL+"/"); code != http.StatusOK {
		t.Error("сессия после 2FA не работает")
	}

	// Recovery-код вместо TOTP.
	_, page := fetch(t, c2, env.ts.URL+"/account")
	m = csrfRe.FindStringSubmatch(page)
	if _, err := c2.PostForm(env.ts.URL+"/logout", url.Values{"csrf": {m[1]}}); err != nil {
		t.Fatal(err)
	}
	jar2, _ := cookiejar.New(nil)
	c3 := &http.Client{Jar: jar2}
	resp = postLogin(t, c3, env.ts.URL, "admin@example.com", "admin-pass-12")
	page2, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m = csrfRe.FindStringSubmatch(string(page2))
	resp, err = c3.PostForm(env.ts.URL+"/login/2fa", url.Values{"csrf": {m[1]}, "code": {recovery[0]}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasSuffix(resp.Request.URL.Path, "/") {
		t.Errorf("recovery-код не пустил: %s", resp.Request.URL.Path)
	}
}

// Пять неверных кодов — ожидание второго фактора сбрасывается.
func TestTwoFactorLockout(t *testing.T) {
	env := setupEnv(t)
	c := login(t, env.ts, "admin@example.com", "admin-pass-12")
	_, account := fetch(t, c, env.ts.URL+"/account")
	m := csrfRe.FindStringSubmatch(account)
	resp, _ := c.PostForm(env.ts.URL+"/account/2fa/start", url.Values{"csrf": {m[1]}})
	setup, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	secret := regexp.MustCompile(`<pre>([A-Z2-7]{16,})</pre>`).FindStringSubmatch(string(setup))[1]
	code, _ := totpCode(secret, time.Now())
	m = csrfRe.FindStringSubmatch(string(setup))
	resp, _ = c.PostForm(env.ts.URL+"/account/2fa/enable", url.Values{"csrf": {m[1]}, "code": {code}})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m = csrfRe.FindStringSubmatch(string(body))
	if out, err := c.PostForm(env.ts.URL+"/logout", url.Values{"csrf": {m[1]}}); err == nil {
		out.Body.Close()
	}

	jar, _ := cookiejar.New(nil)
	c2 := &http.Client{Jar: jar}
	resp = postLogin(t, c2, env.ts.URL, "admin@example.com", "admin-pass-12")
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for i := 0; i < 5; i++ {
		csrf := csrfRe.FindStringSubmatch(string(page))
		if csrf == nil {
			t.Fatalf("нет csrf на шаге %d", i+1)
		}
		resp, err := c2.PostForm(env.ts.URL+"/login/2fa", url.Values{"csrf": {csrf[1]}, "code": {"000000"}})
		if err != nil {
			t.Fatal(err)
		}
		page, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if !strings.Contains(string(page), "Вход в кабинет") {
		t.Fatalf("после 5 ошибок ожидался возврат ко входу, url %s", resp.Request.URL.Path)
	}
	// Ожидание второго фактора сброшено: страница кода уводит на вход.
	resp, err := c2.Get(env.ts.URL + "/login/2fa")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasSuffix(resp.Request.URL.Path, "/login") {
		t.Errorf("после блокировки /login/2fa не увёл на вход: %s", resp.Request.URL.Path)
	}
}

// Без согласия на обработку ПДн кабинет закрыт; согласие фиксируется
// с версией, временем и IP.
func TestConsentGate(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.BootstrapAdmin("admin@example.com", "admin-pass-12")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(store, "")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	resp := postLogin(t, c, ts.URL, "admin@example.com", "admin-pass-12")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasSuffix(resp.Request.URL.Path, "/consent") {
		t.Fatalf("без согласия ожидалась /consent, url %s", resp.Request.URL.Path)
	}
	if !strings.Contains(string(body), "Согласие на обработку") {
		t.Fatalf("нет страницы согласия:\n%s", body)
	}

	// Без галочки согласие не принимается.
	m := csrfRe.FindStringSubmatch(string(body))
	resp, err = c.PostForm(ts.URL+"/consent", url.Values{"csrf": {m[1]}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Без согласия доступ") {
		t.Fatal("согласие принято без подтверждения")
	}

	// С галочкой — доступ открывается.
	m = csrfRe.FindStringSubmatch(string(body))
	resp, err = c.PostForm(ts.URL+"/consent", url.Values{"csrf": {m[1]}, "agree": {"on"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasSuffix(resp.Request.URL.Path, "/") {
		t.Fatalf("после согласия не пустило: %s", resp.Request.URL.Path)
	}
	if code, _ := fetch(t, c, ts.URL+"/"); code != http.StatusOK {
		t.Errorf("главная после согласия: код %d", code)
	}
	got, _ := store.UserByID(admin.ID)
	if got.ConsentVersion != ConsentVersion || got.ConsentAt.IsZero() || got.ConsentIP == "" {
		t.Errorf("согласие не зафиксировано: %+v", got)
	}
}

// Тарифы: лимиты запусков, отключение SCA/DAST и лимит пользователей.
func TestPlanLimits(t *testing.T) {
	old := plans
	plans = append(plans, Plan{
		ID: "test", Name: "Тест", PriceMonth: 100, Users: 1,
		RunsPerDay: 2, RetDays: 30, RetRuns: 2,
	})
	t.Cleanup(func() { plans = old })

	env := setupEnv(t)
	if err := env.store.SetProjectPlan(env.pa.ID, "test", time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// SCA и DAST выключены тарифом.
	for _, path := range []string{"/api/v1/sca", "/api/v1/dast"} {
		req, _ := http.NewRequest(http.MethodPost, env.ts.URL+path, bytes.NewReader([]byte(`{}`)))
		req.Header.Set("Authorization", "Bearer "+env.tokenA)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: код %d, ожидался 403", path, resp.StatusCode)
		}
	}

	// Два запуска в сутки, третий — 429.
	for i, want := range []int{201, 201, 429} {
		body, _ := json.Marshal(sampleRun(fmt.Sprintf("plan-%d", i)))
		req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/runs", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+env.tokenA)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("запуск %d: код %d, ожидался %d", i+1, resp.StatusCode, want)
		}
	}

	// Лимит пользователей: viewer уже в проекте, второй не влезает.
	if _, err := env.store.CreateUser("second@example.com", "second-pass-12", "viewer", nil); err != nil {
		t.Fatal(err)
	}
	var secondID string
	for _, u := range env.store.ListUsers() {
		if u.Email == "second@example.com" {
			secondID = u.ID
		}
	}
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")
	_, page := fetch(t, admin, env.ts.URL+"/admin/users/"+secondID)
	m := csrfRe.FindStringSubmatch(page)
	resp, err := admin.PostForm(env.ts.URL+"/admin/users/"+secondID+"/projects",
		url.Values{"csrf": {m[1]}, "projects": {env.pa.ID}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "допускает 1 пользователей") {
		t.Errorf("лимит пользователей не сработал:\n%s", body)
	}
}

// Неоплаченный тариф блокирует загрузку, но не чтение; платёж продлевает.
func TestBillingPayment(t *testing.T) {
	env := setupEnv(t)
	if err := env.store.SetProjectPlan(env.pa.ID, "team", time.Time{}); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(sampleRun("unpaid"))
	req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/runs", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+env.tokenA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("неоплаченный проект: код %d, ожидался 402", resp.StatusCode)
	}

	pay, err := env.store.AddPayment(env.pa.ID, 9900, 1, "счёт", "первый месяц", "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if pay.Amount != 9900 || pay.Months != 1 {
		t.Fatalf("платёж записан неверно: %+v", pay)
	}
	var paid Project
	for _, pr := range env.store.ListProjects() {
		if pr.ID == env.pa.ID {
			paid = pr
		}
	}
	if !paid.PaidUntil.After(time.Now()) {
		t.Fatal("оплата не продлена")
	}

	req, _ = http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/runs", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+env.tokenA)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("после оплаты: код %d, ожидался 201", resp.StatusCode)
	}
	if _, err := env.store.AddPayment(env.pa.ID, 0, 1, "", "", ""); err == nil {
		t.Error("нулевой платёж должен отвергаться")
	}
	if len(env.store.Payments(env.pa.ID)) != 1 {
		t.Errorf("журнал платежей: %d записей", len(env.store.Payments(env.pa.ID)))
	}

	// Страница тарифов открывается.
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")
	if code, page := fetch(t, admin, env.ts.URL+"/admin/billing"); code != http.StatusOK || !strings.Contains(page, "Журнал платежей") {
		t.Errorf("страница оплаты: код %d", code)
	}
}

// Выключенный пользователь не входит и теряет активную сессию.
func TestUserDisabled(t *testing.T) {
	env := setupEnv(t)
	viewer := login(t, env.ts, "viewer@example.com", "viewer-pass-12")
	var viewerID string
	for _, u := range env.store.ListUsers() {
		if u.Email == "viewer@example.com" {
			viewerID = u.ID
		}
	}
	admin := login(t, env.ts, "admin@example.com", "admin-pass-12")
	_, page := fetch(t, admin, env.ts.URL+"/admin/users")
	m := csrfRe.FindStringSubmatch(page)
	resp, err := admin.PostForm(env.ts.URL+"/admin/users/"+viewerID+"/status",
		url.Values{"csrf": {m[1]}, "status": {"disable"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	_, page = fetch(t, viewer, env.ts.URL+"/")
	if !strings.Contains(page, "Вход в кабинет") {
		t.Error("выключенный пользователь остался в кабинете")
	}
	if _, err := env.store.Authenticate("viewer@example.com", "viewer-pass-12"); err == nil {
		t.Error("выключенный пользователь вошёл по паролю")
	}
}
