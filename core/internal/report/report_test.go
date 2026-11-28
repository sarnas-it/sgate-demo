package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"code.sarnas.ru/sgate/internal/quality"
	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

func sampleRun() runs.Run {
	return runs.Run{
		Meta: runs.Meta{
			ID:        "20261128T120000",
			Repo:      "/home/user/projects/shop",
			Commit:    "abc1234",
			Config:    "analyzers.gost.yaml",
			Started:   time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
			Analyzers: []string{"gosec", "ssa"},
			Coverage:  map[string]int{"gosec": 42, "ssa": 40},
		},
		Findings: []sarif.Finding{
			{Analyzer: "ssa", RuleID: "sgate-ssa-taint-sql", Severity: "high",
				Message: "Ввод пользователя через цепочку вызовов доходит до SQL-запроса.",
				File:    "internal/core/subscribers.go", Line: 605, GOSTType: "6.3а", CWE: "CWE-89"},
			{Analyzer: "gosec", RuleID: "G304", Severity: "medium",
				Message: "Potential file inclusion via variable", File: "cmd/tool.go", Line: 12},
		},
	}
}

func TestPDFContainsCyrillicAndPages(t *testing.T) {
	var buf bytes.Buffer
	opt := Options{Title: "Отчёт о статическом анализе", Customer: "ООО «Пример»", Confidential: true}
	if err := PDF(&buf, sampleRun(), nil, opt); err != nil {
		t.Fatalf("PDF: %v", err)
	}
	out := buf.Bytes()
	if !bytes.HasPrefix(out, []byte("%PDF-")) {
		t.Fatalf("не PDF: %.8s", out)
	}
	if len(out) < 5000 {
		t.Fatalf("подозрительно маленький PDF: %d байт", len(out))
	}
	// Обложка, сводка и страница находок — минимум три страницы.
	if n := bytes.Count(out, []byte("/Type /Page")); n < 3 {
		t.Fatalf("страниц %d, ожидалось не меньше 3", n)
	}
}

func TestPDFWithQuality(t *testing.T) {
	q := quality.Metrics{TB: 2, TP: 2, TW: 40, FP: 10, FPRate: 25, FPAfterTriage: 4,
		FPRateAfterTriage: 10, Triaged: 6, MatchedFindings: 2, Untriaged: 0,
		TriageCoverage: 100, Passed: true, PassedAfterTriage: true}
	var buf bytes.Buffer
	if err := PDF(&buf, sampleRun(), &q, Options{}); err != nil {
		t.Fatalf("PDF: %v", err)
	}
	if buf.Len() < 5000 {
		t.Fatalf("подозрительно маленький PDF: %d байт", buf.Len())
	}
}

func TestMarkdownSummary(t *testing.T) {
	var buf bytes.Buffer
	if err := Markdown(&buf, sampleRun(), nil, Options{Title: "Отчёт"}); err != nil {
		t.Fatalf("Markdown: %v", err)
	}
	text := buf.String()
	for _, want := range []string{"# Отчёт", "shop", "subscribers.go:605", "sgate-ssa-taint-sql"} {
		if !strings.Contains(text, want) {
			t.Errorf("в отчёте нет %q", want)
		}
	}
}

func TestDisplayRepoHidesPath(t *testing.T) {
	if got := displayRepo("/tmp/cve-cache/listmonk"); got != "listmonk" {
		t.Errorf("displayRepo = %q, ожидалось listmonk", got)
	}
	if got := displayRepo("github.com/org/repo"); got != "github.com/org/repo" {
		t.Errorf("displayRepo испортил имя %q", got)
	}
}
