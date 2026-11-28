package analysis

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestIndirectCallTaint — поток «ввод → func-значение в структуре → SQL»
// должен находиться: именно этот случай AST-модули пропускают (7.4).
func TestIndirectCallTaint(t *testing.T) {
	findings, scanned, err := Analyze(filepath.Join("..", "..", "testdata", "indirect"))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(scanned) == 0 {
		t.Fatal("не просканировано ни одного файла")
	}
	var sql []Finding
	for _, f := range findings {
		if f.Rule == "sgate-ssa-taint-sql" {
			sql = append(sql, f)
		}
	}
	if len(sql) != 1 {
		t.Fatalf("ожидалась 1 SQL-находка, получено %d: %+v", len(sql), findings)
	}
	if got := sql[0].File; got != "main.go" {
		t.Errorf("файл находки = %q, ожидался main.go", got)
	}
	// Строка db.Exec внутри exec, а не вызов через структуру: отчёт должен
	// указывать на сток, а не на источник.
	if sql[0].Line != 22 {
		t.Errorf("строка находки = %d, ожидалась 22 (db.Exec в exec)", sql[0].Line)
	}
}

// TestNoFindingsWithoutSource — без источника пользовательских данных
// параметр функции не заражается и SQL не помечается.
func TestNoFindingsWithoutSource(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module example.com/clean\n\ngo 1.26.0\n")
	writeFile(t, dir, "main.go", `package main

import "database/sql"

func run(db *sql.DB, in string) {
	_, _ = db.Exec(in)
}

func main() {}
`)
	findings, _, err := Analyze(dir)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("ожидалось 0 находок, получено %+v", findings)
	}
}

// TestCatalogUnique — идентификаторы правил уникальны и с CWE.
func TestCatalogUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Catalog() {
		if seen[r.ID] {
			t.Fatalf("дубликат правила %q", r.ID)
		}
		seen[r.ID] = true
		if !strings.HasPrefix(r.CWE, "CWE-") || r.Severity == "" || r.Message == "" {
			t.Errorf("правило %q заполнено не полностью: %+v", r.ID, r)
		}
	}
}

// TestNoSSRFFromHeaderLookup — регрессия: r.Header.Get — это map-лукап, а не
// исходящий HTTP-запрос. Раньше он попадал в правило SSRF и давал FP на
// каждом чтении заголовка; контекст, переданный в NewRequestWithContext, тоже
// не должен считаться URL.
func TestNoSSRFFromHeaderLookup(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module example.com/hdr\n\ngo 1.26.0\n")
	writeFile(t, dir, "main.go", `package main

import (
	"net/http"
	"time"
)

const auditURL = "https://audit.internal/events"

func handler(w http.ResponseWriter, r *http.Request) {
	if id := r.Header.Get("X-User-ID"); id != "" {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, auditURL, nil)
		if err == nil {
			_, _ = http.DefaultClient.Do(req)
		}
	}
}

func main() {
	http.HandleFunc("/", handler)
	_ = http.ListenAndServe(":0", nil)
	time.Sleep(0)
}
`)
	findings, _, err := Analyze(dir)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	for _, f := range findings {
		if f.Rule == "sgate-ssa-taint-ssrf" {
			t.Fatalf("ложный SSRF на Header.Get/фиксированном URL: %+v", f)
		}
	}
}

// TestPreparedStatementNotSink — у *sql.Stmt нет SQL-аргумента, поэтому
// параметры запроса не должны считаться вторым аргументом-запросом.
// Регрессия: на listmonk подготовленные запросы давали десятки ложных
// SQL-находок (c.q.UpdateUserProfile.Exec(id, name, ...)).
func TestPreparedStatementNotSink(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module example.com/stmt\n\ngo 1.26.0\n")
	writeFile(t, dir, "main.go", `package main

import (
	"database/sql"
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	stmt, err := db.Prepare("UPDATE users SET name = ? WHERE id = ?")
	if err != nil {
		return
	}
	defer stmt.Close()
	_, _ = stmt.Exec(r.FormValue("name"), r.FormValue("id"))
}

func main() {}
`)
	findings, _, err := Analyze(dir)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	for _, f := range findings {
		if f.Rule == "sgate-ssa-taint-sql" {
			t.Fatalf("ложная SQL-находка на подготовленном запросе: %+v", f)
		}
	}
}

// TestWhitelistSanitizesSortParam — значение, проверенное по белому списку и
// заменённое на константу, не должно давать SQL-находку: это штатная защита
// sort/order-параметров (listmonk: strSliceContains + подстановка).
func TestWhitelistSanitizesSortParam(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{
			name: "contains-whitelist",
			body: `	v := r.URL.Query().Get("sort")
	if !contains(allowed, v) {
		v = "name"
	}
	_, _ = db.Query("SELECT * FROM t ORDER BY " + v)`,
			want: 0,
		},
		{
			name: "not-equal-whitelist",
			body: `	v := r.URL.Query().Get("sort")
	if v != "name" && v != "created_at" {
		v = "name"
	}
	_, _ = db.Query("SELECT * FROM t ORDER BY " + v)`,
			want: 0,
		},
		{
			name: "equality-is-not-whitelist",
			body: `	v := r.URL.Query().Get("sort")
	if v == "name" {
		v = "created_at"
	}
	_, _ = db.Query("SELECT * FROM t ORDER BY " + v)`,
			want: 1,
		},
		{
			name: "contains-on-valid-branch",
			body: `	v := r.URL.Query().Get("sort")
	if contains(allowed, v) {
		v = "name"
	}
	_, _ = db.Query("SELECT * FROM t ORDER BY " + v)`,
			want: 1,
		},
		{
			name: "no-check",
			body: `	v := r.URL.Query().Get("sort")
	_, _ = db.Query("SELECT * FROM t ORDER BY " + v)`,
			want: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "go.mod", "module example.com/whitelist\n\ngo 1.26.0\n")
			writeFile(t, dir, "main.go", `package main

import (
	"database/sql"
	"net/http"
)

var allowed = []string{"name", "created_at"}
var db *sql.DB

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func handler(w http.ResponseWriter, r *http.Request) {
`+tc.body+`
}

func main() {}
`)
			findings, _, err := Analyze(dir)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			var sqlFindings int
			for _, f := range findings {
				if f.Rule == "sgate-ssa-taint-sql" {
					sqlFindings++
				}
			}
			if sqlFindings != tc.want {
				t.Fatalf("SQL-находок %d, ожидалось %d: %+v", sqlFindings, tc.want, findings)
			}
		})
	}
}
