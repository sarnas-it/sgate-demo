// sgatedast — discovery и запуск DAST-сканеров в согласованном scope.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"code.sarnas.ru/sgate/internal/dast"
	"code.sarnas.ru/sgate/internal/policy"
	"code.sarnas.ru/sgate/internal/sarif"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "discover":
		runDiscover(os.Args[2:])
	case "scan":
		runScan(os.Args[2:])
	case "passive":
		runPassive(os.Args[2:])
	case "authz":
		runAuthz(os.Args[2:])
	case "brute":
		runBrute(os.Args[2:])
	case "anon":
		runAnon(os.Args[2:])
	case "checklist":
		runChecklist(os.Args[2:])
	case "report":
		runReport(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sgatedast discover|scan|passive|authz|brute|anon|checklist|report [flags]")
}

func runDiscover(args []string) {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	scopePath := fs.String("scope", "dast/scope.example.yaml", "путь к scope")
	out := fs.String("out", "", "записать URL в файл")
	fs.Parse(args)

	scope, err := dast.Load(*scopePath)
	if err != nil {
		fail(err)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	urls, err := dast.Discover(context.Background(), client, scope)
	if err != nil {
		fail(err)
	}
	for _, u := range urls {
		fmt.Println(u)
	}
	fmt.Fprintf(os.Stderr, "найдено целей: %d, scope: %s\n", len(urls), scope.Target)
	if *out != "" {
		if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
			fail(err)
		}
		var b []byte
		for _, u := range urls {
			b = append(b, []byte(u+"\n")...)
		}
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			fail(err)
		}
	}
}

func runPassive(args []string) {
	fs := flag.NewFlagSet("passive", flag.ExitOnError)
	scopePath := fs.String("scope", "dast/scope.example.yaml", "путь к scope")
	out := fs.String("out", "dast/out/passive.json", "JSON-отчёт")
	sarifOut := fs.String("sarif-out", "", "SARIF-отчёт")
	findingsOut := fs.String("findings-out", "", "дописать находки в общий JSONL")
	cabinetOut := fs.String("cabinet-out", "", "JSON для загрузки в кабинет")
	block := fs.String("block", "high", "порог блокировки")
	fs.Parse(args)

	scope, err := dast.Load(*scopePath)
	if err != nil {
		fail(err)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	findings, err := dast.PassiveScan(context.Background(), client, scope)
	if err != nil {
		fail(err)
	}
	findings = dast.Dedup(findings)
	blocking := policy.Blocking(findings, *block)
	for _, f := range findings {
		mark := "warn "
		if policy.Rank(f.Severity) >= policy.Rank(*block) {
			mark = "BLOCK"
		}
		fmt.Printf("[%s] %s %s %s — %s\n", mark, f.File, f.Severity, f.RuleID, f.Message)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fail(err)
	}
	b, _ := json.MarshalIndent(findings, "", "  ")
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		fail(err)
	}
	if *findingsOut != "" {
		if err := dast.AppendFindings(*findingsOut, findings); err != nil {
			fail(err)
		}
	}
	if *cabinetOut != "" {
		if err := writeCabinet(*cabinetOut, "passive-wstg", findings); err != nil {
			fail(err)
		}
	}
	if *sarifOut != "" {
		if err := writeSARIF(*sarifOut, findings); err != nil {
			fail(err)
		}
		fmt.Fprintf(os.Stderr, "SARIF: %s\n", *sarifOut)
	}
	fmt.Fprintf(os.Stderr, "итог passive: %d находок, %d блокирующих, отчёт: %s\n", len(findings), len(blocking), *out)
	if len(blocking) > 0 {
		os.Exit(1)
	}
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	scopePath := fs.String("scope", "dast/scope.example.yaml", "путь к scope")
	scannersPath := fs.String("scanners", "dast/scanners.yaml", "путь к scanners.yaml")
	id := fs.String("id", "zap-baseline", "id сканера")
	outDir := fs.String("out", "dast/out", "каталог отчётов")
	block := fs.String("block", "high", "порог блокировки, если нет policy")
	policyPath := fs.String("policy", "", "путь к dast/policy.yaml")
	confirm := fs.Bool("confirm", false, "подтвердить согласованный стенд")
	reportPath := fs.String("report", "", "путь к markdown-отчёту (по умолчанию out/report.md)")
	sarifOut := fs.String("sarif-out", "", "SARIF-отчёт")
	findingsOut := fs.String("findings-out", "", "дописать находки в общий JSONL")
	fs.Parse(args)

	if !*confirm && os.Getenv("DAST_CONFIRM") != "1" {
		fail(fmt.Errorf("нужно подтверждение: -confirm или DAST_CONFIRM=1"))
	}
	scope, err := dast.Load(*scopePath)
	if err != nil {
		fail(err)
	}
	if !scope.Allowed(scope.Target) {
		fail(fmt.Errorf("target вне scope: %s", scope.Target))
	}
	cfg, err := dast.LoadScanners(*scannersPath)
	if err != nil {
		fail(err)
	}
	var spec *dast.Scanner
	for i := range cfg.Scanners {
		if cfg.Scanners[i].ID == *id {
			spec = &cfg.Scanners[i]
			break
		}
	}
	if spec == nil {
		fail(fmt.Errorf("scanner %q not found", *id))
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fail(err)
	}
	authHeader, err := scope.AuthHeader()
	if err != nil {
		fail(err)
	}
	authValue, err := scope.AuthValue()
	if err != nil {
		fail(err)
	}
	user := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	path, err := spec.Run(context.Background(), scope.Target, filepath.Dir(*scannersPath), *outDir, user, authHeader, authValue)
	if err != nil {
		fail(err)
	}
	var findings []sarif.Finding
	switch spec.Format {
	case "zap-json":
		findings, err = dast.ParseZAPJSON(path, spec.ID)
	case "nuclei-jsonl":
		findings, err = dast.ParseNucleiJSONL(path, spec.ID)
	case "ferox-json":
		findings, err = dast.ParseFeroxJSON(path, spec.ID)
	default:
		err = fmt.Errorf("unsupported scanner format %q", spec.Format)
	}
	if err != nil {
		fail(err)
	}
	findings = dast.Dedup(findings)
	var dastPolicy *dast.Policy
	if *policyPath != "" {
		dastPolicy, err = dast.LoadPolicy(*policyPath)
		if err != nil {
			fail(err)
		}
	}
	// В отчёт попадают только URL внутри scope.
	filtered := findings[:0]
	for _, f := range findings {
		if scope.Allowed(f.File) {
			filtered = append(filtered, f)
		}
	}
	findings = filtered
	sort.SliceStable(findings, func(i, j int) bool {
		return policy.Rank(findings[i].Severity) > policy.Rank(findings[j].Severity)
	})
	var blocking, warnings []sarif.Finding
	excepted := 0
	if dastPolicy != nil {
		blocking, warnings, excepted = dastPolicy.Evaluate(findings)
	} else {
		blocking = policy.Blocking(findings, *block)
		for _, f := range findings {
			if policy.Rank(f.Severity) < policy.Rank(*block) {
				warnings = append(warnings, f)
			}
		}
	}
	for _, f := range findings {
		mark := "warn "
		if dastPolicy != nil {
			if dastPolicyBlocking(dastPolicy, f) {
				mark = "BLOCK"
			}
		} else if policy.Rank(f.Severity) >= policy.Rank(*block) {
			mark = "BLOCK"
		}
		fmt.Printf("[%s] %s %s %s — %s\n", mark, f.File, f.Severity, f.RuleID, f.Message)
	}
	report := *reportPath
	if report == "" {
		report = filepath.Join(*outDir, "report.md")
	}
	if f, err := os.Create(report); err == nil {
		_ = dast.WriteMarkdown(f, dast.Report{
			Target: scope.Target, Scanners: []string{spec.ID}, Findings: findings,
			Blocking: len(blocking), Warnings: len(warnings), Excepted: excepted,
		})
		f.Close()
		fmt.Fprintf(os.Stderr, "markdown-отчёт: %s\n", report)
	}
	if *findingsOut != "" {
		if err := dast.AppendFindings(*findingsOut, findings); err != nil {
			fail(err)
		}
	}
	if *sarifOut != "" {
		if err := writeSARIF(*sarifOut, findings); err != nil {
			fail(err)
		}
		fmt.Fprintf(os.Stderr, "SARIF: %s\n", *sarifOut)
	}
	fmt.Fprintf(os.Stderr, "итог DAST: %d находок, %d блокирующих, %d исключений, отчёт: %s\n", len(findings), len(blocking), excepted, path)
	if len(blocking) > 0 {
		os.Exit(1)
	}
}

func dastPolicyBlocking(p *dast.Policy, f sarif.Finding) bool {
	blocking, _, _ := p.Evaluate([]sarif.Finding{f})
	return len(blocking) > 0
}

// runBrute — перебор пароля по списку и проверка ограничения попыток.
func runBrute(args []string) {
	fs := flag.NewFlagSet("brute", flag.ExitOnError)
	configPath := fs.String("config", "dast/brute.example.yaml", "файл проверки входа")
	out := fs.String("out", "dast/out/brute.json", "JSON-отчёт")
	findingsOut := fs.String("findings-out", "", "дописать находки в общий JSONL")
	cabinetOut := fs.String("cabinet-out", "", "JSON для загрузки в кабинет")
	block := fs.String("block", "high", "порог блокировки")
	confirm := fs.Bool("confirm", false, "подтвердить согласованный стенд")
	fs.Parse(args)
	if !*confirm && os.Getenv("DAST_CONFIRM") != "1" {
		fail(fmt.Errorf("нужно подтверждение: -confirm или DAST_CONFIRM=1"))
	}
	cfg, err := dast.LoadBrute(*configPath)
	if err != nil {
		fail(err)
	}
	findings, err := dast.RunBrute(context.Background(), &http.Client{Timeout: 20 * time.Second}, cfg)
	if err != nil {
		fail(err)
	}
	findings = dast.Dedup(findings)
	writeFindings(findings, *out, *findingsOut, *cabinetOut, "brute-force", *block)
}

// runAnon — поиск ручек, которые отвечают без авторизации.
func runAnon(args []string) {
	fs := flag.NewFlagSet("anon", flag.ExitOnError)
	configPath := fs.String("config", "dast/anon.example.yaml", "файл проверки доступа")
	out := fs.String("out", "dast/out/anon.json", "JSON-отчёт")
	findingsOut := fs.String("findings-out", "", "дописать находки в общий JSONL")
	cabinetOut := fs.String("cabinet-out", "", "JSON для загрузки в кабинет")
	block := fs.String("block", "high", "порог блокировки")
	confirm := fs.Bool("confirm", false, "подтвердить согласованный стенд")
	fs.Parse(args)
	if !*confirm && os.Getenv("DAST_CONFIRM") != "1" {
		fail(fmt.Errorf("нужно подтверждение: -confirm или DAST_CONFIRM=1"))
	}
	cfg, err := dast.LoadAnon(*configPath)
	if err != nil {
		fail(err)
	}
	findings, err := dast.RunAnon(context.Background(), &http.Client{Timeout: 20 * time.Second}, cfg)
	if err != nil {
		fail(err)
	}
	findings = dast.Dedup(findings)
	writeFindings(findings, *out, *findingsOut, *cabinetOut, "anon-access", *block)
}

// writeCabinet пишет файл в формате кабинета: {"scanners":[...],"findings":[...]}.
// Один файл — один сканер: кабинет обновляет результаты только этого
// сканера и не затирает остальные.
func writeCabinet(path, scanner string, findings []sarif.Finding) error {
	if findings == nil {
		findings = []sarif.Finding{}
	}
	payload := struct {
		Scanners []string        `json:"scanners"`
		Findings []sarif.Finding `json:"findings"`
	}{Scanners: []string{scanner}, Findings: findings}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// writeFindings печатает находки, пишет JSON и общий JSONL.
func writeFindings(findings []sarif.Finding, out, findingsOut, cabinetOut, scanner, block string) {
	for _, f := range findings {
		mark := "warn "
		if policy.Rank(f.Severity) >= policy.Rank(block) {
			mark = "BLOCK"
		}
		fmt.Printf("[%s] %s %s — %s\n", mark, f.Severity, f.File, f.Message)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		fail(err)
	}
	b, _ := json.MarshalIndent(findings, "", "  ")
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		fail(err)
	}
	if findingsOut != "" {
		if err := dast.AppendFindings(findingsOut, findings); err != nil {
			fail(err)
		}
	}
	if cabinetOut != "" {
		if err := writeCabinet(cabinetOut, scanner, findings); err != nil {
			fail(err)
		}
	}
}

// runChecklist пишет чек-лист пентестера по уже собранным находкам.
func runChecklist(args []string) {
	fs := flag.NewFlagSet("checklist", flag.ExitOnError)
	findingsList := fs.String("findings", "", "JSON-отчёты сканеров через запятую")
	scanners := fs.String("scanners", "", "запущенные сканеры через запятую (для 0 находок)")
	target := fs.String("target", "", "цель проверки")
	out := fs.String("out", "dast/out/checklist.md", "markdown-чек-лист")
	fs.Parse(args)
	if *findingsList == "" && *scanners == "" {
		fail(fmt.Errorf("нужен -findings или -scanners"))
	}
	var findings []sarif.Finding
	for _, path := range splitList(*findingsList) {
		part, err := loadFindings(path)
		if err != nil {
			fail(err)
		}
		findings = append(findings, part...)
	}
	dast.Annotate(findings)
	items := dast.Checklist(findings, splitList(*scanners))
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fail(err)
	}
	f, err := os.Create(*out)
	if err != nil {
		fail(err)
	}
	defer f.Close()
	if err := dast.WriteChecklist(f, *target, items); err != nil {
		fail(err)
	}
	checked, partial, missing := dast.ChecklistSummary(items)
	fmt.Fprintf(os.Stderr, "чек-лист: %s (проверено %d, частично/находки %d, не проверено %d)\n", *out, checked, partial, missing)
}

// loadFindings читает массив находок или отчёт кабинета {"findings": [...]}.
func loadFindings(path string) ([]sarif.Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var findings []sarif.Finding
	if err := json.Unmarshal(raw, &findings); err == nil {
		return findings, nil
	}
	var wrapper struct {
		Findings []sarif.Finding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return wrapper.Findings, nil
}

func splitList(s string) []string {
	out := make([]string, 0, 4)
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func runReport(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	findingsPath := fs.String("findings", "", "JSONL с находками")
	outDir := fs.String("out", "dast/out", "каталог отчётов")
	target := fs.String("target", "", "цель для отчёта")
	policyPath := fs.String("policy", "", "путь к dast/policy.yaml")
	extraScanners := fs.String("scanners", "", "дополнительные сканеры через запятую (например, authz при 0 находок)")
	block := fs.String("block", "high", "порог, если нет policy")
	sarifOut := fs.String("sarif-out", "", "SARIF-отчёт")
	jsonOut := fs.String("json-out", "", "JSON для кабинета (scanners + findings)")
	fs.Parse(args)
	if *findingsPath == "" {
		fail(fmt.Errorf("нужен -findings"))
	}
	findings, err := dast.ReadFindings(*findingsPath)
	if err != nil {
		fail(err)
	}
	findings = dast.Dedup(findings)
	var blocking, warnings []sarif.Finding
	excepted := 0
	if *policyPath != "" {
		p, err := dast.LoadPolicy(*policyPath)
		if err != nil {
			fail(err)
		}
		blocking, warnings, excepted = p.Evaluate(findings)
	} else {
		blocking = policy.Blocking(findings, *block)
		for _, f := range findings {
			if policy.Rank(f.Severity) < policy.Rank(*block) {
				warnings = append(warnings, f)
			}
		}
	}
	seen := map[string]bool{}
	var scanners []string
	addScanner := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" && !seen[name] {
			seen[name] = true
			scanners = append(scanners, name)
		}
	}
	for _, f := range findings {
		addScanner(f.Analyzer)
	}
	for _, name := range strings.Split(*extraScanners, ",") {
		addScanner(name)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fail(err)
	}
	reportPath := filepath.Join(*outDir, "report.md")
	f, err := os.Create(reportPath)
	if err != nil {
		fail(err)
	}
	if err := dast.WriteMarkdown(f, dast.Report{
		Target: *target, Scanners: scanners, Findings: findings,
		Blocking: len(blocking), Warnings: len(warnings), Excepted: excepted,
	}); err != nil {
		fail(err)
	}
	f.Close()
	if *sarifOut == "" {
		*sarifOut = filepath.Join(*outDir, "report.sarif")
	}
	if err := writeSARIF(*sarifOut, findings); err != nil {
		fail(err)
	}
	if *jsonOut != "" {
		payload := struct {
			Scanners []string        `json:"scanners"`
			Findings []sarif.Finding `json:"findings"`
		}{Scanners: scanners, Findings: findings}
		if payload.Findings == nil {
			payload.Findings = []sarif.Finding{}
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
			fail(err)
		}
		fmt.Fprintf(os.Stderr, "JSON кабинета: %s\n", *jsonOut)
	}
	fmt.Fprintf(os.Stderr, "сводный отчёт: %s\nSARIF: %s\nитог: %d находок, %d блокирующих, %d исключений\n",
		reportPath, *sarifOut, len(findings), len(blocking), excepted)
	if len(blocking) > 0 {
		os.Exit(1)
	}
}

func writeSARIF(path string, findings []sarif.Finding) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return sarif.Write(f, findings, "SGATE-DAST")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "sgatedast:", err)
	os.Exit(2)
}

// runAuthz выполняет матрицу ролей (ATHZ): сверяет фактические коды ответов
// с ожидаемыми для каждой роли. Отклонение — находка, а не «нет данных».
func runAuthz(args []string) {
	fs := flag.NewFlagSet("authz", flag.ExitOnError)
	matrixPath := fs.String("matrix", "", "файл матрицы ролей")
	out := fs.String("out", "dast/out/authz.json", "JSON-отчёт")
	sarifOut := fs.String("sarif-out", "", "SARIF-отчёт")
	findingsOut := fs.String("findings-out", "", "дописать находки в общий JSONL")
	cabinetOut := fs.String("cabinet-out", "", "JSON для загрузки в кабинет")
	block := fs.String("block", "high", "порог блокировки")
	fs.Parse(args)
	if *matrixPath == "" {
		fail(fmt.Errorf("нужен -matrix"))
	}

	m, err := dast.LoadAuthzMatrix(*matrixPath)
	if err != nil {
		fail(err)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	findings, err := dast.RunAuthz(context.Background(), client, m)
	if err != nil {
		fail(err)
	}
	findings = dast.Dedup(findings)
	blocking := policy.Blocking(findings, *block)
	for _, f := range findings {
		mark := "warn "
		if policy.Rank(f.Severity) >= policy.Rank(*block) {
			mark = "BLOCK"
		}
		fmt.Printf("[%s] %s %s — %s\n", mark, f.Severity, f.File, f.Message)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fail(err)
	}
	b, _ := json.MarshalIndent(findings, "", "  ")
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		fail(err)
	}
	if *findingsOut != "" {
		if err := dast.AppendFindings(*findingsOut, findings); err != nil {
			fail(err)
		}
	}
	if *cabinetOut != "" {
		if err := writeCabinet(*cabinetOut, "authz", findings); err != nil {
			fail(err)
		}
	}
	if *sarifOut != "" {
		if err := writeSARIF(*sarifOut, findings); err != nil {
			fail(err)
		}
	}
	fmt.Fprintf(os.Stderr, "итог authz: %d отклонений, %d блокирующих, отчёт: %s\n", len(findings), len(blocking), *out)
	if len(blocking) > 0 {
		os.Exit(1)
	}
}
