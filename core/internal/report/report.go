// Package report собирает отчёт по сохранённому запуску SGATE: сводку,
// условия запуска, показатели ГОСТ 8.4 (если передан квалификационный набор)
// и список находок. PDF генерируется офлайн, без внешних утилит; кириллица —
// шрифты Go, встроенные в бинарник.
package report

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"

	"code.sarnas.ru/sgate/internal/quality"
	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

// Options — оформление отчёта.
type Options struct {
	Title        string // заголовок, по умолчанию «Отчёт о статическом анализе»
	Customer     string // заказчик или проект (необязательно)
	Confidential bool   // пометка «Конфиденциально» на обложке
}

var severityOrder = []string{"critical", "high", "medium", "low", "note", ""}

var severityLabel = map[string]string{
	"critical": "Критично",
	"high":     "Высокий",
	"medium":   "Средний",
	"low":      "Низкий",
	"note":     "Инфо",
	"":         "Не указан",
}

// severityColor — цвет плашки по уровню.
var severityColor = map[string][3]int{
	"critical": {190, 18, 60},
	"high":     {234, 88, 12},
	"medium":   {202, 138, 4},
	"low":      {37, 99, 235},
	"note":     {100, 116, 139},
	"":         {100, 116, 139},
}

// PDF записывает отчёт в формате PDF. q может быть nil — тогда раздел 8.4
// не выводится.
func PDF(w io.Writer, r runs.Run, q *quality.Metrics, opt Options) error {
	title := opt.Title
	if title == "" {
		title = "Отчёт о статическом анализе"
	}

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
		pdf.CellFormat(0, 5, fmt.Sprintf("SGATE · запуск %s · стр. %d из {nb}", r.Meta.ID, pdf.PageNo()),
			"", 0, "R", false, 0, "")
	})
	pdf.AliasNbPages("{nb}")

	cover(pdf, r, opt, title)
	summaryPage(pdf, r, q)
	findingsPages(pdf, r.Findings)

	if err := pdf.Output(w); err != nil {
		return fmt.Errorf("pdf: %w", err)
	}
	return nil
}

func cover(pdf *fpdf.Fpdf, r runs.Run, opt Options, title string) {
	pdf.AddPage()
	pdf.SetFillColor(11, 16, 32)
	pdf.Rect(0, 0, 210, 297, "F")

	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont("sans", "B", 40)
	pdf.SetXY(16, 64)
	pdf.CellFormat(0, 16, "SGATE", "", 0, "L", false, 0, "")

	pdf.SetFont("sans", "", 15)
	pdf.SetTextColor(148, 163, 184)
	pdf.SetXY(16, 84)
	pdf.MultiCell(170, 7, title, "", "L", false)

	pdf.SetFont("sans", "B", 22)
	pdf.SetTextColor(255, 255, 255)
	pdf.SetXY(16, 112)
	pdf.MultiCell(170, 9, oneLine(displayRepo(r.Meta.Repo), 70), "", "L", false)

	if opt.Customer != "" {
		pdf.SetFont("sans", "", 11)
		pdf.SetTextColor(148, 163, 184)
		pdf.SetXY(16, 124)
		pdf.MultiCell(170, 6, opt.Customer, "", "L", false)
	}

	// Условия запуска — короткой строкой на обложке.
	started := r.Meta.Started
	if started.IsZero() {
		started = time.Now()
	}
	pdf.SetFont("sans", "", 10)
	pdf.SetTextColor(203, 213, 225)
	pdf.SetXY(16, 210)
	pdf.MultiCell(170, 6, fmt.Sprintf("Дата: %s\nЗапуск: %s\nАнализаторов: %d · находок: %d",
		started.Local().Format("02.01.2006 15:04"), r.Meta.ID, len(r.Meta.Analyzers), len(r.Findings)),
		"", "L", false)

	if opt.Confidential {
		pdf.SetFont("sans", "B", 9)
		pdf.SetTextColor(248, 113, 113)
		pdf.SetXY(16, 270)
		pdf.CellFormat(0, 6, "КОНФИДЕНЦИАЛЬНО · только для получателя", "", 0, "L", false, 0, "")
	}
}

func summaryPage(pdf *fpdf.Fpdf, r runs.Run, q *quality.Metrics) {
	pdf.AddPage()
	pdf.SetTextColor(15, 23, 42)

	sectionTitle(pdf, "Сводка")

	bySeverity := map[string]int{}
	byAnalyzer := map[string]int{}
	for _, f := range r.Findings {
		bySeverity[normalizeSeverity(f.Severity)]++
		byAnalyzer[f.Analyzer]++
	}

	blocking := 0
	for _, sev := range []string{"critical", "high"} {
		blocking += bySeverity[sev]
	}

	kpi := []struct {
		label string
		value string
	}{
		{"Всего находок", fmt.Sprint(len(r.Findings))},
		{"Критичных и высоких", fmt.Sprint(blocking)},
		{"Анализаторов", fmt.Sprint(len(r.Meta.Analyzers))},
		{"Файлов (макс.)", fmt.Sprint(maxCoverage(r.Meta.Coverage))},
	}
	x := 16.0
	y := pdf.GetY()
	for _, item := range kpi {
		pdf.SetFillColor(241, 245, 249)
		pdf.RoundedRect(x, y, 41, 21, 2, "1234", "F")
		pdf.SetFont("sans", "", 7)
		pdf.SetTextColor(71, 85, 105)
		pdf.SetXY(x+2.5, y+3)
		pdf.CellFormat(36, 4, item.label, "", 0, "L", false, 0, "")
		pdf.SetFont("sans", "B", 15)
		pdf.SetTextColor(15, 23, 42)
		pdf.SetXY(x+2.5, y+7)
		pdf.CellFormat(36, 8, item.value, "", 0, "L", false, 0, "")
		x += 43.5
	}
	pdf.SetY(y + 25)

	// Условия запуска (ГОСТ 8.8).
	sectionSubtitle(pdf, "Условия запуска")
	kv := [][2]string{
		{"Репозиторий", displayRepo(r.Meta.Repo)},
		{"Ревизия", emptyDash(r.Meta.Commit)},
		{"Конфигурация", emptyDash(displayRepo(r.Meta.Config))},
		{"Анализаторы", strings.Join(r.Meta.Analyzers, ", ")},
		{"Сбойные анализаторы", emptyDash(strings.Join(r.Meta.Failed, ", "))},
		{"Покрытие (файлов)", coverageLine(r.Meta.Coverage)},
	}
	for _, row := range kv {
		pdf.SetFont("sans", "", 8.5)
		pdf.SetTextColor(100, 116, 139)
		pdf.CellFormat(40, 5.5, row[0], "", 0, "L", false, 0, "")
		pdf.SetTextColor(15, 23, 42)
		pdf.MultiCell(0, 5.5, row[1], "", "L", false)
	}

	if q != nil {
		qualitySection(pdf, q)
	}

	pdf.SetY(pdf.GetY() + 2)
	sectionSubtitle(pdf, "По уровню критичности")
	for _, sev := range severityOrder {
		n := bySeverity[sev]
		if n == 0 {
			continue
		}
		sevBar(pdf, severityLabel[sev], n, len(r.Findings), severityColor[sev])
	}

	sectionSubtitle(pdf, "По анализаторам")
	analyzers := make([]string, 0, len(byAnalyzer))
	for a := range byAnalyzer {
		analyzers = append(analyzers, a)
	}
	sort.Strings(analyzers)
	for _, a := range analyzers {
		sevBar(pdf, a, byAnalyzer[a], len(r.Findings), [3]int{14, 159, 110})
	}
}

func qualitySection(pdf *fpdf.Fpdf, q *quality.Metrics) {
	pdf.SetY(pdf.GetY() + 2)
	sectionSubtitle(pdf, "Качество по ГОСТ Р 71207-2024 (8.4)")

	rows := [][2]string{
		{"Ошибок в наборе (TB)", fmt.Sprint(q.TB)},
		{"Обнаружено (TP)", fmt.Sprint(q.TP)},
		{"Пропущено (FN)", fmt.Sprint(q.FN)},
		{"Предупреждений критических типов (TW)", fmt.Sprint(q.TW)},
		{"Ложных по ГОСТ (неразмеченное = ложное)", fmt.Sprintf("%d (%.1f %%)", q.FP, q.FPRate)},
		{"Триаж: разобрано", fmt.Sprintf("%d из %d (%.1f %%)", q.MatchedFindings+q.Triaged, q.TW, q.TriageCoverage)},
		{"Ложных после триажа", fmt.Sprintf("%d (%.1f %%)", q.FPAfterTriage, q.FPRateAfterTriage)},
		{"Не разобрано", fmt.Sprint(q.Untriaged)},
	}
	for _, row := range rows {
		pdf.SetFont("sans", "", 8.5)
		pdf.SetTextColor(100, 116, 139)
		pdf.CellFormat(95, 5.5, row[0], "", 0, "L", false, 0, "")
		pdf.SetTextColor(15, 23, 42)
		pdf.CellFormat(0, 5.5, row[1], "", 1, "L", false, 0, "")
	}

	verdict := "НЕ ПРОЙДЕН"
	color := [3]int{190, 18, 60}
	if q.Passed {
		verdict = "ПРОЙДЕН"
		color = [3]int{14, 159, 110}
	}
	if q.PassedAfterTriage {
		verdict += " · после триажа пройден"
	} else if q.Untriaged > 0 {
		verdict += " · после триажа не применим (разобрано не всё)"
	}
	pdf.SetFont("sans", "B", 9)
	pdf.SetTextColor(color[0], color[1], color[2])
	pdf.CellFormat(0, 7, "Порог 8.4: "+verdict, "", 1, "L", false, 0, "")
}

func findingsPages(pdf *fpdf.Fpdf, findings []sarif.Finding) {
	if len(findings) == 0 {
		pdf.AddPage()
		sectionTitle(pdf, "Находки")
		pdf.SetFont("sans", "", 11)
		pdf.SetTextColor(71, 85, 105)
		pdf.MultiCell(0, 6, "Блокирующих находок нет. Это не заменяет проверку покрытия: "+
			"убедитесь, что анализаторы действительно просканировали файлы (раздел «Условия запуска»).", "", "L", false)
		return
	}

	pdf.AddPage()
	sectionTitle(pdf, fmt.Sprintf("Находки (%d)", len(findings)))

	sorted := make([]sarif.Finding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		si, sj := severityRank(sorted[i].Severity), severityRank(sorted[j].Severity)
		if si != sj {
			return si < sj
		}
		if sorted[i].File != sorted[j].File {
			return sorted[i].File < sorted[j].File
		}
		return sorted[i].Line < sorted[j].Line
	})

	lastSeverity := ""
	for i, f := range sorted {
		sev := normalizeSeverity(f.Severity)
		if sev != lastSeverity {
			lastSeverity = sev
			ensureSpace(pdf, 14)
			pdf.SetFont("sans", "B", 10)
			c := severityColor[sev]
			pdf.SetTextColor(c[0], c[1], c[2])
			pdf.CellFormat(0, 8, strings.ToUpper(severityLabel[sev]), "", 1, "L", false, 0, "")
		}
		drawFinding(pdf, i+1, f, sev)
	}
}

func drawFinding(pdf *fpdf.Fpdf, number int, f sarif.Finding, sev string) {
	const (
		pageWidth = 210.0
		margin    = 16.0
		width     = pageWidth - 2*margin
	)
	msg := strings.TrimSpace(f.Message)
	if msg == "" {
		msg = f.Description
	}
	if msg == "" {
		msg = f.RuleID
	}
	pdf.SetFont("sans", "", 8.5)
	lines := pdf.SplitText(clean(msg), width-2)
	if len(lines) > 4 {
		lines = append(lines[:4], "…")
	}
	height := 5.2 + float64(len(lines))*4.2 + 3
	ensureSpace(pdf, height)

	x, y := pdf.GetX(), pdf.GetY()

	// Номер и уровень.
	c := severityColor[sev]
	pdf.SetFillColor(c[0], c[1], c[2])
	pdf.RoundedRect(x, y, 9, 5, 1, "1234", "F")
	pdf.SetFont("sans", "B", 7.5)
	pdf.SetTextColor(255, 255, 255)
	pdf.SetXY(x, y)
	pdf.CellFormat(9, 5, fmt.Sprint(number), "", 0, "C", false, 0, "")

	// Правило и расположение.
	pdf.SetFont("mono", "", 7.5)
	pdf.SetTextColor(51, 65, 85)
	pdf.SetXY(x+11, y)
	pdf.CellFormat(0, 5, oneLine(f.Analyzer+"/"+f.RuleID, 58), "", 0, "L", false, 0, "")
	pdf.SetTextColor(71, 85, 105)
	pdf.SetXY(x+82, y)
	loc := fmt.Sprintf("%s:%d", f.File, f.Line)
	if f.Line == 0 {
		loc = f.File
	}
	pdf.CellFormat(0, 5, oneLine(loc, 70), "", 0, "L", false, 0, "")

	// Сообщение.
	pdf.SetFont("sans", "", 8.5)
	pdf.SetTextColor(15, 23, 42)
	pdf.SetXY(x+2, y+5.4)
	pdf.MultiCell(width-2, 4.2, strings.Join(lines, "\n"), "", "L", false)

	// Тип ГОСТ и разметка — мелкой строкой, если есть.
	meta := []string{}
	if f.GOSTType != "" {
		meta = append(meta, "ГОСТ "+f.GOSTType)
	}
	if f.CWE != "" {
		meta = append(meta, f.CWE)
	}
	if f.Marking != "" {
		meta = append(meta, "триаж: "+f.Marking)
	}
	if len(meta) > 0 {
		pdf.SetFont("sans", "", 7.5)
		pdf.SetTextColor(100, 116, 139)
		pdf.SetX(x + 2)
		pdf.CellFormat(0, 4.5, strings.Join(meta, " · "), "", 1, "L", false, 0, "")
	}

	pdf.SetDrawColor(226, 232, 240)
	pdf.Line(margin, pdf.GetY()+1, pageWidth-margin, pdf.GetY()+1)
	pdf.SetY(pdf.GetY() + 3)
}

// Markdown — тот же отчёт для вставки в тикет или письмо.
func Markdown(w io.Writer, r runs.Run, q *quality.Metrics, opt Options) error {
	title := opt.Title
	if title == "" {
		title = "Отчёт о статическом анализе"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	fmt.Fprintf(&b, "**Репозиторий:** `%s`  \n", r.Meta.Repo)
	if r.Meta.Commit != "" {
		fmt.Fprintf(&b, "**Ревизия:** `%s`  \n", r.Meta.Commit)
	}
	fmt.Fprintf(&b, "**Запуск:** %s  \n", r.Meta.ID)
	if !r.Meta.Started.IsZero() {
		fmt.Fprintf(&b, "**Дата:** %s  \n", r.Meta.Started.Local().Format("02.01.2006 15:04"))
	}
	fmt.Fprintf(&b, "**Анализаторы:** %s  \n", strings.Join(r.Meta.Analyzers, ", "))
	fmt.Fprintf(&b, "**Находок:** %d\n\n", len(r.Findings))

	if q != nil {
		b.WriteString(q.Markdown("Качество по ГОСТ Р 71207-2024"))
		b.WriteString("\n")
	}

	b.WriteString("## Находки\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("Блокирующих находок нет. Проверьте покрытие анализаторов в метаданных запуска.\n")
	} else {
		b.WriteString("| # | Уровень | Правило | Расположение | Сообщение |\n|---|---|---|---|---|\n")
		for i, f := range r.Findings {
			fmt.Fprintf(&b, "| %d | %s | `%s/%s` | `%s:%d` | %s |\n",
				i+1, severityLabel[normalizeSeverity(f.Severity)], f.Analyzer, f.RuleID, f.File, f.Line,
				strings.ReplaceAll(clean(f.Message), "|", "\\|"))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func sectionTitle(pdf *fpdf.Fpdf, title string) {
	pdf.SetFont("sans", "B", 18)
	pdf.SetTextColor(15, 23, 42)
	pdf.CellFormat(0, 10, title, "", 1, "L", false, 0, "")
	pdf.SetDrawColor(14, 159, 110)
	pdf.SetLineWidth(0.8)
	pdf.Line(16, pdf.GetY()+1, 50, pdf.GetY()+1)
	pdf.SetLineWidth(0.2)
	pdf.SetY(pdf.GetY() + 6)
}

func sectionSubtitle(pdf *fpdf.Fpdf, title string) {
	pdf.SetFont("sans", "B", 11)
	pdf.SetTextColor(30, 41, 59)
	pdf.CellFormat(0, 8, title, "", 1, "L", false, 0, "")
	pdf.SetY(pdf.GetY() + 1)
}

func sevBar(pdf *fpdf.Fpdf, label string, value, total int, color [3]int) {
	const barWidth = 90.0
	width := 0.0
	if total > 0 {
		width = barWidth * float64(value) / float64(total)
	}
	if width < 1.2 {
		width = 1.2
	}
	pdf.SetFont("sans", "", 8.5)
	pdf.SetTextColor(71, 85, 105)
	pdf.CellFormat(45, 5.5, label, "", 0, "L", false, 0, "")
	y := pdf.GetY()
	pdf.SetFillColor(226, 232, 240)
	pdf.RoundedRect(pdf.GetX(), y+1.2, barWidth, 3, 1, "1234", "F")
	pdf.SetFillColor(color[0], color[1], color[2])
	pdf.RoundedRect(pdf.GetX(), y+1.2, width, 3, 1, "1234", "F")
	pdf.SetX(pdf.GetX() + barWidth + 3)
	pdf.SetTextColor(15, 23, 42)
	pdf.CellFormat(0, 5.5, fmt.Sprint(value), "", 1, "L", false, 0, "")
}

func ensureSpace(pdf *fpdf.Fpdf, height float64) {
	if pdf.GetY()+height > 297-18 {
		pdf.AddPage()
	}
}

func normalizeSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "high", "medium", "low", "note":
		return s
	default:
		return ""
	}
}

func severityRank(s string) int {
	for i, v := range severityOrder {
		if v == normalizeSeverity(s) {
			return i
		}
	}
	return len(severityOrder)
}

// maxCoverage — максимум по анализаторам, а не сумма: один и тот же файл
// открывают несколько анализаторов, сумма завышала бы охват.
func maxCoverage(c map[string]int) int {
	max := 0
	for _, n := range c {
		if n > max {
			max = n
		}
	}
	return max
}

// displayRepo показывает имя проекта, а не локальный путь сканирования.
func displayRepo(repo string) string {
	if repo == "" {
		return "—"
	}
	if filepath.IsAbs(repo) || strings.HasPrefix(repo, "..") {
		return filepath.Base(filepath.Clean(repo))
	}
	return repo
}

func coverageLine(c map[string]int) string {
	if len(c) == 0 {
		return "—"
	}
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, c[k]))
	}
	return strings.Join(parts, " · ")
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

// clean убирает управляющие символы, которые ломают вёрстку и PDF.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
}

// oneLine обрезает длинную строку по рунам, не разрывая UTF-8.
func oneLine(s string, limit int) string {
	s = clean(s)
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit-1]) + "…"
}
