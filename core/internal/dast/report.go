package dast

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"code.sarnas.ru/sgate/internal/policy"
	"code.sarnas.ru/sgate/internal/sarif"
)

// Report — сводка DAST-прогона для ИБ.
type Report struct {
	Target   string
	Date     time.Time
	Scanners []string
	Findings []sarif.Finding
	Blocking int
	Warnings int
	Excepted int
}

// WriteMarkdown пишет отчёт: сводка, находки, покрытие WSTG, ограничения.
func WriteMarkdown(w io.Writer, r Report) error {
	if r.Date.IsZero() {
		r.Date = time.Now()
	}
	Annotate(r.Findings)
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	fmt.Fprintf(w, "# DAST-отчёт SGATE\n\n")
	fmt.Fprintf(w, "- Цель: `%s`\n", r.Target)
	fmt.Fprintf(w, "- Дата: %s\n", r.Date.Format("2006-01-02 15:04"))
	fmt.Fprintf(w, "- Сканеры: %s\n", strings.Join(r.Scanners, ", "))
	fmt.Fprintf(w, "- Находок: %d, блокирующих: %d, предупреждений: %d, исключений: %d\n\n", len(r.Findings), r.Blocking, r.Warnings, r.Excepted)
	fmt.Fprintf(w, "## Severity\n\n")
	fmt.Fprintf(w, "| Severity | Находок |\n|---|---:|\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(w, "| %s | %d |\n", sev, counts[sev])
	}
	fmt.Fprintf(w, "\n## Находки\n\n")
	if len(r.Findings) == 0 {
		fmt.Fprintf(w, "Находок нет.\n\n")
	} else {
		fmt.Fprintf(w, "| Severity | Rule | URL | Что | Стандарты |\n|---|---|---|---|---|\n")
		findings := append([]sarif.Finding(nil), r.Findings...)
		sort.SliceStable(findings, func(i, j int) bool {
			return policy.Rank(findings[i].Severity) > policy.Rank(findings[j].Severity)
		})
		for _, f := range findings {
			fmt.Fprintf(w, "| %s | `%s` | `%s` | %s | %s |\n", f.Severity, md(f.RuleID), md(f.File), md(f.Message), md(RefLine(f.Refs)))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "## Покрытие OWASP WSTG\n\n")
	fmt.Fprintf(w, "| Категория | Статус | Что проверено / чего не хватает |\n|---|---|---|\n")
	for _, c := range CoverageWithFindings(r.Findings, r.Scanners) {
		fmt.Fprintf(w, "| %s | %s | %s |\n", md(c.Title), c.Status, md(c.Reason))
	}
	fmt.Fprintf(w, "\n## Ограничения\n\n")
	fmt.Fprintf(w, "- активные проверки только на стенде/по согласованному scope;\n")
	fmt.Fprintf(w, "- baseline не заменяет full scan с аутентификацией;\n")
	fmt.Fprintf(w, "- ложные срабатывания разбираются вручную;\n")
	fmt.Fprintf(w, "- отчёт не является пентестом и не гарантирует отсутствие уязвимостей.\n")
	return nil
}

// WSTGStatus — одна категория WSTG в отчёте.
type WSTGStatus struct {
	Title  string
	Status string
	Reason string
}

// Coverage — покрытие по списку сканеров, без учёта находок.
func Coverage(scanners []string) []WSTGStatus {
	return CoverageWithFindings(nil, scanners)
}

// CoverageWithFindings — покрытие с находками: пункт со находками получает
// статус «находки», а не «проверено».
func CoverageWithFindings(findings []sarif.Finding, scanners []string) []WSTGStatus {
	items := Checklist(findings, scanners)
	out := make([]WSTGStatus, 0, len(items))
	for _, it := range items {
		out = append(out, WSTGStatus{
			Title:  it.ID + " — " + it.Title,
			Status: it.Status,
			Reason: it.Note,
		})
	}
	return out
}

func md(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
