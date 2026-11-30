package cabinet

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"

	"code.sarnas.ru/sgate/internal/dast"
	"code.sarnas.ru/sgate/internal/runs"
)

// projectReportInput — всё, что попадает в отчёт по проекту.
type projectReportInput struct {
	Project  Project
	Run      *runs.Run // последний SAST-запуск, может быть nil
	SCA      *SCAReport
	DAST     *DASTReport
	Coverage []dast.ChecklistItem
}

var repSeverityOrder = []string{"critical", "high", "medium", "low", "note", ""}

var repSeverityLabel = map[string]string{
	"critical": "Критично", "high": "Высокий", "medium": "Средний",
	"low": "Низкий", "note": "Инфо", "": "Не указан",
}

var repSeverityColor = map[string][3]int{
	"critical": {190, 18, 60}, "high": {234, 88, 12}, "medium": {202, 138, 4},
	"low": {37, 99, 235}, "note": {100, 116, 139}, "": {100, 116, 139},
}

func normalizeRepSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "note", "info":
		if strings.ToLower(s) == "info" {
			return "note"
		}
		return strings.ToLower(s)
	}
	return ""
}

// ProjectPDF собирает один отчёт по проекту: SAST, зависимости, DAST и
// покрытие WSTG. PDF без внешних утилит, кириллица — встроенные шрифты Go.
func ProjectPDF(w io.Writer, in projectReportInput) error {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(16, 16, 16)
	pdf.SetAutoPageBreak(true, 18)
	pdf.AddUTF8FontFromBytes("sans", "", goregular.TTF)
	pdf.AddUTF8FontFromBytes("sans", "B", gobold.TTF)
	pdf.AddUTF8FontFromBytes("mono", "", gomono.TTF)
	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		pdf.SetFont("sans", "", 7.5)
		pdf.SetTextColor(120, 130, 150)
		pdf.CellFormat(0, 5, fmt.Sprintf("%s · стр. %d из {nb}", in.Project.Name, pdf.PageNo()),
			"", 0, "R", false, 0, "")
	})
	pdf.AliasNbPages("{nb}")

	projectCover(pdf, in)
	projectSummary(pdf, in)
	projectSAST(pdf, in)
	projectSCA(pdf, in)
	projectDAST(pdf, in)
	projectCoverage(pdf, in)

	if err := pdf.Output(w); err != nil {
		return fmt.Errorf("pdf: %w", err)
	}
	return nil
}

func projectCover(pdf *fpdf.Fpdf, in projectReportInput) {
	pdf.AddPage()
	pdf.SetFillColor(11, 16, 32)
	pdf.Rect(0, 0, 210, 297, "F")
	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont("sans", "B", 34)
	pdf.SetXY(16, 92)
	pdf.CellFormat(0, 14, "SGATE", "", 1, "L", false, 0, "")
	pdf.SetFont("sans", "B", 20)
	pdf.SetXY(16, 112)
	pdf.CellFormat(0, 10, "Отчёт по проекту", "", 1, "L", false, 0, "")
	pdf.SetFont("sans", "", 14)
	pdf.SetTextColor(190, 200, 215)
	pdf.SetXY(16, 128)
	pdf.CellFormat(0, 8, in.Project.Name, "", 1, "L", false, 0, "")
	if in.Project.Repo != "" {
		pdf.SetFont("mono", "", 10)
		pdf.SetXY(16, 138)
		pdf.CellFormat(0, 6, in.Project.Repo, "", 1, "L", false, 0, "")
	}
	pdf.SetFont("sans", "", 9)
	pdf.SetTextColor(150, 160, 175)
	pdf.SetXY(16, 152)
	pdf.CellFormat(0, 6, "Сформирован: "+time.Now().Format("02.01.2006 15:04"), "", 1, "L", false, 0, "")
	pdf.SetXY(16, 275)
	pdf.SetFont("sans", "B", 9)
	pdf.SetTextColor(255, 255, 255)
	pdf.CellFormat(0, 6, "КОНФИДЕНЦИАЛЬНО", "", 1, "L", false, 0, "")
	pdf.SetFont("sans", "", 8)
	pdf.SetTextColor(150, 160, 175)
	pdf.CellFormat(0, 5, "Отчёт не является пентестом и не гарантирует отсутствие уязвимостей.", "", 1, "L", false, 0, "")
}

func projectSummary(pdf *fpdf.Fpdf, in projectReportInput) {
	projectAddPage(pdf, "Сводка")

	sast := map[string]int{}
	if in.Run != nil {
		for _, f := range in.Run.Findings {
			sast[normalizeRepSeverity(f.Severity)]++
		}
	}
	sca := map[string]int{}
	if in.SCA != nil {
		for _, p := range in.SCA.Vulnerable {
			for _, a := range p.Advisories {
				sca[normalizeRepSeverity(a.Severity)]++
			}
		}
	}
	dastCounts := map[string]int{}
	if in.DAST != nil {
		for _, f := range in.DAST.Findings {
			dastCounts[normalizeRepSeverity(f.Severity)]++
		}
	}

	projectSection(pdf, "Что проверено")
	projectRow(pdf, "Статический анализ (SAST)",
		fmt.Sprintf("%d находок", len(sast)), sumSev(sast))
	if in.Run != nil {
		projectNote(pdf, fmt.Sprintf("Последний запуск %s · %s · %s",
			in.Run.Meta.ID, in.Run.Meta.Commit, in.Run.Meta.Started.Local().Format("02.01.2006 15:04")))
	}
	scaVuln := 0
	if in.SCA != nil {
		scaVuln = len(in.SCA.Vulnerable)
	}
	projectRow(pdf, "Зависимости (SCA)",
		fmt.Sprintf("%d уязвимых пакетов", scaVuln), sumSev(sca))
	if in.SCA != nil {
		projectNote(pdf, fmt.Sprintf("Проверено пакетов: %d · обновлён %s",
			in.SCA.Checked, in.SCA.Updated.Local().Format("02.01.2006 15:04")))
	}
	dastTotal := 0
	if in.DAST != nil {
		dastTotal = len(in.DAST.Findings)
	}
	projectRow(pdf, "Динамический анализ (DAST)",
		fmt.Sprintf("%d находок", dastTotal), sumSev(dastCounts))
	if in.DAST != nil {
		projectNote(pdf, "Сканеры: "+strings.Join(in.DAST.Scanners, ", "))
	}

	checked, partial, missing := dast.ChecklistSummary(in.Coverage)
	projectRow(pdf, "Покрытие OWASP WSTG",
		fmt.Sprintf("проверено %d, частично %d, не проверено %d", checked, partial, missing), "")
}

func projectRow(pdf *fpdf.Fpdf, title, value, detail string) {
	pdf.SetFont("sans", "B", 10)
	pdf.SetTextColor(15, 23, 42)
	pdf.CellFormat(70, 7, title, "", 0, "L", false, 0, "")
	pdf.SetFont("sans", "", 10)
	pdf.CellFormat(60, 7, value, "", 0, "L", false, 0, "")
	pdf.SetFont("sans", "", 8)
	pdf.SetTextColor(100, 116, 139)
	pdf.MultiCell(0, 5, detail, "", "L", false)
}

func projectNote(pdf *fpdf.Fpdf, text string) {
	pdf.SetFont("sans", "", 8)
	pdf.SetTextColor(100, 116, 139)
	pdf.SetX(16)
	pdf.MultiCell(0, 4.5, text, "", "L", false)
}

func sumSev(counts map[string]int) string {
	parts := make([]string, 0, 4)
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if counts[sev] > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", repSeverityLabel[sev], counts[sev]))
		}
	}
	return strings.Join(parts, " · ")
}

func projectSAST(pdf *fpdf.Fpdf, in projectReportInput) {
	if in.Run == nil {
		return
	}
	projectAddPage(pdf, "Статический анализ (SAST)")
	projectSubtitle(pdf, fmt.Sprintf("Запуск %s · репозиторий %s", in.Run.Meta.ID, in.Run.Meta.Repo))
	if len(in.Run.Findings) == 0 {
		projectNote(pdf, "Находок нет.")
		return
	}
	projectTableHeader(pdf, "Уровень", "Проблема", "Где")
	for _, f := range in.Run.Findings {
		projectFindingRow(pdf, f.Severity, Describe(f), baseName(f.File)+fmt.Sprintf(":%d", f.Line))
	}
}

func projectSCA(pdf *fpdf.Fpdf, in projectReportInput) {
	if in.SCA == nil {
		return
	}
	projectAddPage(pdf, "Уязвимые зависимости (SCA)")
	projectSubtitle(pdf, fmt.Sprintf("Проверено пакетов: %d · уязвимых: %d", in.SCA.Checked, len(in.SCA.Vulnerable)))
	if len(in.SCA.Vulnerable) == 0 {
		projectNote(pdf, "Уязвимых зависимостей нет.")
		return
	}
	projectTableHeader(pdf, "Уровень", "Пакет и уязвимость", "Исправлено в")
	for _, p := range in.SCA.Vulnerable {
		for _, a := range p.Advisories {
			text := fmt.Sprintf("%s %s — %s (%s)", p.Name, p.Version, a.Summary, a.ID)
			fixed := strings.Join(a.Fixed, ", ")
			if fixed == "" {
				fixed = "—"
			}
			projectFindingRow(pdf, a.Severity, text, fixed)
		}
	}
}

func projectDAST(pdf *fpdf.Fpdf, in projectReportInput) {
	if in.DAST == nil {
		return
	}
	projectAddPage(pdf, "Динамический анализ (DAST)")
	projectSubtitle(pdf, "Сканеры: "+strings.Join(in.DAST.Scanners, ", "))
	if len(in.DAST.Findings) == 0 {
		projectNote(pdf, "Находок нет.")
		return
	}
	projectTableHeader(pdf, "Уровень", "Проблема", "Запрос")
	for _, f := range in.DAST.Findings {
		endpoint := endpoint(f.Evidence)
		if endpoint == "" {
			endpoint = f.File
		}
		text := f.Message
		if refs := dast.RefLine(f.Refs); refs != "" {
			text += " (" + refs + ")"
		}
		projectFindingRow(pdf, f.Severity, text, endpoint)
	}
}

func projectCoverage(pdf *fpdf.Fpdf, in projectReportInput) {
	if len(in.Coverage) == 0 {
		return
	}
	projectAddPage(pdf, "Покрытие OWASP WSTG")
	projectSubtitle(pdf, "Что проверено автоматически, где есть находки и что осталось вручную.")
	pdf.SetFont("sans", "B", 8)
	pdf.SetTextColor(100, 116, 139)
	pdf.CellFormat(22, 6, "Пункт", "", 0, "L", false, 0, "")
	pdf.CellFormat(120, 6, "Проверка", "", 0, "L", false, 0, "")
	pdf.CellFormat(24, 6, "Статус", "", 0, "L", false, 0, "")
	pdf.CellFormat(0, 6, "Находок", "", 1, "L", false, 0, "")
	pdf.SetTextColor(15, 23, 42)
	for _, it := range in.Coverage {
		projectEnsureSpace(pdf, 9)
		pdf.SetFont("sans", "", 8)
		pdf.CellFormat(22, 6, it.ID, "", 0, "L", false, 0, "")
		pdf.CellFormat(120, 6, clipText(it.Title, 78), "", 0, "L", false, 0, "")
		pdf.CellFormat(24, 6, it.Status, "", 0, "L", false, 0, "")
		pdf.CellFormat(0, 6, fmt.Sprint(it.Count), "", 1, "L", false, 0, "")
	}
}

func projectFindingRow(pdf *fpdf.Fpdf, severity, text, where string) {
	projectEnsureSpace(pdf, 12)
	sev := normalizeRepSeverity(severity)
	c := repSeverityColor[sev]
	pdf.SetFillColor(c[0], c[1], c[2])
	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont("sans", "B", 7.5)
	pdf.CellFormat(20, 6, repSeverityLabel[sev], "", 0, "C", true, 0, "")
	pdf.SetTextColor(15, 23, 42)
	pdf.SetFont("sans", "", 8)
	pdf.CellFormat(118, 6, clipText(text, 96), "", 0, "L", false, 0, "")
	pdf.SetFont("mono", "", 7)
	pdf.SetTextColor(71, 85, 105)
	pdf.CellFormat(0, 6, clipText(where, 42), "", 1, "L", false, 0, "")
}

func projectTableHeader(pdf *fpdf.Fpdf, a, b, c string) {
	pdf.SetFont("sans", "B", 8)
	pdf.SetTextColor(100, 116, 139)
	pdf.CellFormat(20, 6, a, "", 0, "L", false, 0, "")
	pdf.CellFormat(118, 6, b, "", 0, "L", false, 0, "")
	pdf.CellFormat(0, 6, c, "", 1, "L", false, 0, "")
}

func projectAddPage(pdf *fpdf.Fpdf, title string) {
	pdf.AddPage()
	projectSection(pdf, title)
}

func projectSection(pdf *fpdf.Fpdf, title string) {
	pdf.SetFont("sans", "B", 16)
	pdf.SetTextColor(15, 23, 42)
	pdf.CellFormat(0, 10, title, "", 1, "L", false, 0, "")
	pdf.Ln(2)
}

func projectSubtitle(pdf *fpdf.Fpdf, text string) {
	pdf.SetFont("sans", "", 8.5)
	pdf.SetTextColor(100, 116, 139)
	pdf.MultiCell(0, 5, text, "", "L", false)
	pdf.Ln(2)
	pdf.SetTextColor(15, 23, 42)
}

func projectEnsureSpace(pdf *fpdf.Fpdf, h float64) {
	if pdf.GetY()+h > 275 {
		pdf.AddPage()
	}
}

func clipText(s string, limit int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "…"
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}
