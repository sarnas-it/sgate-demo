package cabinet

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

func sampleRun(id string) runs.Run {
	return runs.Run{
		Meta: runs.Meta{
			ID:        id,
			Repo:      "github.com/acme/app",
			Commit:    "abc1234",
			Config:    "analyzers.yaml",
			Started:   time.Now().UTC(),
			Analyzers: []string{"gosec", "ssa"},
		},
		Findings: []sarif.Finding{
			{Analyzer: "ssa", RuleID: "sgate-ssa-taint-sql", Severity: "high",
				Message: "SQL-инъекция", File: "internal/db.go", Line: 10, GOSTType: "6.3а"},
			{Analyzer: "gosec", RuleID: "G304", Severity: "medium",
				Message: "file inclusion", File: "cmd/tool.go", Line: 12},
		},
	}
}

func TestBootstrapAndSessions(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BootstrapAdmin("", ""); err == nil {
		t.Fatal("без email/пароля первый админ не должен создаваться")
	}
	admin, err := store.BootstrapAdmin("Admin@Example.com", "long-password")
	if err != nil {
		t.Fatal(err)
	}
	if admin.Role != "admin" || admin.Email != "admin@example.com" {
		t.Fatalf("админ создан неверно: %+v", admin)
	}
	if _, err := store.Authenticate("admin@example.com", "wrong"); err == nil {
		t.Fatal("неверный пароль не должен проходить")
	}
	u, err := store.Authenticate("admin@example.com", "long-password")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateSession(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := store.SessionUser(token); !ok || got.ID != u.ID {
		t.Fatal("сессия не находится")
	}
	store.DeleteSession(token)
	if _, ok := store.SessionUser(token); ok {
		t.Fatal("удалённая сессия должна быть недействительной")
	}
}

func TestProjectTokenLifecycle(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, token, err := store.CreateProject("App", "github.com/acme/app")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := store.ProjectByToken(token); !ok || got.ID != p.ID {
		t.Fatal("токен не находит проект")
	}
	if _, _, err := store.CreateProject("Dup", "github.com/acme/app"); err == nil {
		t.Fatal("дубликат repo должен отвергаться")
	}
	newToken, err := store.RotateToken(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.ProjectByToken(token); ok {
		t.Fatal("старый токен должен перестать работать")
	}
	if _, ok := store.ProjectByToken(newToken); !ok {
		t.Fatal("новый токен не работает")
	}
	if _, ok := store.ProjectByToken("garbage"); ok {
		t.Fatal("мусорный токен не должен проходить")
	}
}

func TestRunsIsolation(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pa, _, _ := store.CreateProject("A", "github.com/acme/a")
	pb, _, _ := store.CreateProject("B", "github.com/acme/b")
	ra, err := store.SaveRun(pa.ID, sampleRun("run-a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveRun(pb.ID, sampleRun("run-b")); err != nil {
		t.Fatal(err)
	}
	if ra.Meta.Project != pa.ID {
		t.Fatalf("project не проставлен: %+v", ra.Meta)
	}
	list, err := store.ListRuns([]string{pa.ID}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Meta.ID != "run-a" {
		t.Fatalf("изоляция списка нарушена: %+v", list)
	}
	if _, err := store.GetRun(pb.ID, "run-a"); err != ErrNotFound {
		t.Fatal("запуск чужого проекта не должен читаться")
	}
	if _, err := store.SaveRun("../bad", sampleRun("x")); err == nil {
		t.Fatal("некорректный project id должен отвергаться")
	}
	if _, err := store.SaveRun(pa.ID, sampleRun("../x")); err == nil {
		t.Fatal("некорректный run id должен отвергаться")
	}
}

func TestUsersAndProjectsFor(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pa, _, _ := store.CreateProject("A", "github.com/acme/a")
	pb, _, _ := store.CreateProject("B", "github.com/acme/b")
	if _, err := store.CreateUser("v@example.com", "password-1234", "viewer", []string{pa.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("v@example.com", "password-2345", "viewer", nil); err == nil {
		t.Fatal("дубликат email должен отвергаться")
	}
	if _, err := store.CreateUser("x@example.com", "short", "viewer", nil); err == nil {
		t.Fatal("короткий пароль должен отвергаться")
	}
	v, err := store.Authenticate("v@example.com", "password-1234")
	if err != nil {
		t.Fatal(err)
	}
	got := store.ProjectsFor(v)
	if len(got) != 1 || got[0].ID != pa.ID {
		t.Fatalf("viewer видит не те проекты: %+v", got)
	}
	admin := User{Role: "admin"}
	if len(store.ProjectsFor(admin)) != 2 {
		t.Fatal("admin должен видеть все проекты")
	}
	_ = pb
}

// TestSaveNormalizesRepoAndConfig — в кабинете не должно быть пути с машины
// разработчика: repo берётся из проекта, конфиг — только имя файла.
func TestSaveNormalizesRepoAndConfig(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := store.CreateProject("Demo", "sarnas-it/sgate-demo")
	if err != nil {
		t.Fatal(err)
	}
	run := sampleRun("norm-1")
	run.Meta.Repo = "/home/basili4/GolandProjects/sgate-demo"
	run.Meta.Config = "/home/basili4/GolandProjects/sgate-demo/core/analyzers.yaml"
	run.Findings = []sarif.Finding{{Analyzer: "bandit", RuleID: "B404", Severity: "low", Message: "Consider possible security implications"}}

	saved, err := store.SaveRun(p.ID, run)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Meta.Repo != "sarnas-it/sgate-demo" {
		t.Fatalf("repo = %q", saved.Meta.Repo)
	}
	if saved.Meta.Config != "analyzers.yaml" {
		t.Fatalf("config = %q", saved.Meta.Config)
	}

	got, err := store.GetRun(p.ID, "norm-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Meta.Repo != "sarnas-it/sgate-demo" || got.Meta.Config != "analyzers.yaml" {
		t.Fatalf("при чтении не нормализовано: repo=%q config=%q", got.Meta.Repo, got.Meta.Config)
	}
	if Describe(got.Findings[0]) == "Consider possible security implications" {
		t.Fatal("в UI попадёт английский текст вместо пояснения")
	}
}

func TestSCAStore(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := store.CreateProject("Demo", "sarnas-it/sgate-demo")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"checked":12,"vulnerable":[{"ecosystem":"npm","name":"next","version":"16.3.8","advisories":[{"id":"GHSA-x","severity":"CRITICAL","summary":"RCE","fixed":["16.4.1"]}]}]}`)
	rep, err := store.SaveSCA(p.ID, raw)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Project != p.ID || len(rep.Vulnerable) != 1 {
		t.Fatalf("отчёт сохранён неверно: %+v", rep)
	}
	st := rep.Stats()
	if st.Critical != 1 || st.Checked != 12 || st.WorstLevel != "critical" {
		t.Fatalf("сводка неверна: %+v", st)
	}
	got, ok := store.SCA(p.ID)
	if !ok || len(got.Vulnerable) != 1 {
		t.Fatal("отчёт не читается")
	}
	if _, err := store.SaveSCA("bad-id", raw); err == nil {
		t.Fatal("некорректный project id должен отвергаться")
	}
}

// Новый DAST-отчёт заменяет результаты только своих сканеров: прогон
// passive не должен обнулять authz/anon/brute.
func TestSaveDASTMergesByScanner(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := store.CreateProject("Demo", "sarnas-it/sgate-demo")
	if err != nil {
		t.Fatal(err)
	}
	passive := []byte(`{"scanners":["passive-wstg"],"findings":[{"analyzer":"passive-wstg","rule_id":"passive-csp","severity":"medium","message":"нет CSP","file":"http://demo/","line":1}]}`)
	if _, err := store.SaveDAST(p.ID, passive); err != nil {
		t.Fatal(err)
	}
	authz := []byte(`{"scanners":["authz"],"findings":[{"analyzer":"authz","rule_id":"authz-matrix","severity":"high","message":"IDOR","file":"http://demo/api/projects/2","line":1}]}`)
	if _, err := store.SaveDAST(p.ID, authz); err != nil {
		t.Fatal(err)
	}
	got, _ := store.DAST(p.ID)
	if len(got.Findings) != 2 {
		t.Fatalf("после двух сканеров ожидалось 2 находки, получено %d", len(got.Findings))
	}
	if len(got.ScannerUpdated) != 2 {
		t.Errorf("нет свежести по сканерам: %+v", got.ScannerUpdated)
	}

	// Повторный passive без находок: его находки уходят, authz остаётся.
	passiveEmpty := []byte(`{"scanners":["passive-wstg"],"findings":[]}`)
	if _, err := store.SaveDAST(p.ID, passiveEmpty); err != nil {
		t.Fatal(err)
	}
	got, _ = store.DAST(p.ID)
	if len(got.Findings) != 1 || got.Findings[0].Analyzer != "authz" {
		t.Fatalf("authz потерян после passive-прогона: %+v", got.Findings)
	}
	if !containsString(got.Scanners, "passive-wstg") || !containsString(got.Scanners, "authz") {
		t.Errorf("список сканеров потерян: %+v", got.Scanners)
	}
}

// state.json без версии мигрируется на месте; версия из будущего — отказ,
// чтобы старая сборка не съела новые поля.
func TestStateVersion(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state.json"),
		[]byte(`{"users":[],"projects":[],"sessions":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStore(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"version": 1`) {
		t.Errorf("версия не проставлена:\n%s", raw)
	}

	future := t.TempDir()
	if err := os.WriteFile(filepath.Join(future, "state.json"),
		[]byte(`{"version":99,"users":[],"projects":[],"sessions":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStore(future); err == nil || !strings.Contains(err.Error(), "новее") {
		t.Fatalf("state.json из будущего должен отвергаться, получено: %v", err)
	}
}

// Ретенция удаляет и старое по возрасту, и лишнее сверх лимита на проект.
func TestCleanupRetention(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := store.CreateProject("A", "github.com/acme/a")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	// три старых (40–42 дня) и три свежих (1–3 дня)
	for i := 0; i < 3; i++ {
		r := sampleRun(fmt.Sprintf("old%d", i))
		r.Meta.Started = now.Add(-time.Duration(40+i) * 24 * time.Hour)
		if _, err := store.SaveRun(p.ID, r); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		r := sampleRun(fmt.Sprintf("new%d", i))
		r.Meta.Started = now.Add(-time.Duration(i+1) * 24 * time.Hour)
		if _, err := store.SaveRun(p.ID, r); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := store.CleanupRetention(30*24*time.Hour, 2)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 4 {
		t.Errorf("удалено %d, ожидалось 4", removed)
	}
	left, _ := store.ListRuns([]string{p.ID}, 50)
	if len(left) != 2 {
		t.Fatalf("осталось %d запусков, ожидалось 2", len(left))
	}
	for _, r := range left {
		if strings.HasPrefix(r.Meta.ID, "old") {
			t.Errorf("старый запуск не удалён: %s", r.Meta.ID)
		}
	}
}

// Сброс пароля по одноразовому токену: пароль меняется, токен умирает,
// старый пароль перестаёт работать.
func TestPasswordResetToken(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.BootstrapAdmin("admin@example.com", "admin-pass-12")
	if err != nil {
		t.Fatal(err)
	}
	token, expires, err := store.CreatePasswordReset(admin.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || !expires.After(time.Now()) {
		t.Fatalf("плохой токен: %q %v", token, expires)
	}
	if !store.ResetValid(token) {
		t.Fatal("токен должен быть действителен")
	}
	if _, err := store.ConsumePasswordReset(token, "short"); err == nil {
		t.Fatal("короткий пароль должен отвергаться")
	}
	u, err := store.ConsumePasswordReset(token, "new-admin-pass-12")
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "admin@example.com" || u.PasswordHash != "" {
		t.Errorf("вернулся неверный пользователь: %+v", u)
	}
	if _, err := store.Authenticate("admin@example.com", "new-admin-pass-12"); err != nil {
		t.Errorf("новый пароль не работает: %v", err)
	}
	if _, err := store.Authenticate("admin@example.com", "admin-pass-12"); err == nil {
		t.Error("старый пароль всё ещё работает")
	}
	if store.ResetValid(token) {
		t.Error("токен должен быть погашен")
	}
	if _, err := store.ConsumePasswordReset(token, "another-pass-12"); err == nil {
		t.Error("повторное использование токена должно отвергаться")
	}
}

// 2FA: включение по коду, recovery-код одноразовый, выключение по паролю.
func TestTOTPStore(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	u, err := store.BootstrapAdmin("admin@example.com", "admin-pass-12")
	if err != nil {
		t.Fatal(err)
	}
	secret := GenerateTOTPSecret()
	if err := store.StartTOTP(u.ID, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnableTOTP(u.ID, "000000"); err == nil {
		t.Fatal("неверный код не должен включать 2FA")
	}
	code, _ := totpCode(secret, time.Now())
	codes, err := store.EnableTOTP(u.ID, code)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 8 {
		t.Fatalf("recovery-кодов %d, ожидалось 8", len(codes))
	}
	got, _ := store.UserByID(u.ID)
	if !got.TOTPEnabled || got.TOTPSecret == "" {
		t.Fatal("2FA не включилась")
	}
	ok, err := store.CheckTOTP(u.ID, code)
	if err != nil || !ok {
		t.Fatalf("код не принят: %v", err)
	}
	if ok, _ := store.CheckTOTP(u.ID, "000000"); ok && code != "000000" {
		t.Error("мусорный код принят")
	}
	if ok, err := store.CheckTOTP(u.ID, codes[0]); err != nil || !ok {
		t.Fatalf("recovery-код не принят: %v", err)
	}
	if ok, _ := store.CheckTOTP(u.ID, codes[0]); ok {
		t.Error("recovery-код принят повторно")
	}
	if err := store.DisableTOTP(u.ID, "wrong-pass", code); err == nil {
		t.Error("неверный пароль выключил 2FA")
	}
	if err := store.DisableTOTP(u.ID, "admin-pass-12", code); err != nil {
		t.Fatalf("выключение 2FA: %v", err)
	}
	got, _ = store.UserByID(u.ID)
	if got.TOTPEnabled || got.TOTPSecret != "" {
		t.Error("2FA не выключилась")
	}
}
