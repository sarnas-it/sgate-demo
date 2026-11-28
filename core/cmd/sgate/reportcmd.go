package main

import (
	"flag"
	"fmt"
	"os"

	"code.sarnas.ru/sgate/internal/marking"
	"code.sarnas.ru/sgate/internal/quality"
	"code.sarnas.ru/sgate/internal/report"
	"code.sarnas.ru/sgate/internal/runs"
)

// cmdReport собирает готовый отчёт по сохранённому запуску: PDF для заказчика
// или Markdown для тикета. Квалификационный набор необязателен — с ним в
// отчёт попадает раздел 8.4 с учётом триажа.
func cmdReport(args []string) (int, error) {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	runDir := fs.String("run", "", "каталог запуска (.sgate/runs/<id>)")
	manifest := fs.String("manifest", "", "квалификационный набор для раздела 8.4 (необязательно)")
	marksPath := fs.String("markings", ".sgate/markings.json", "файл разметки (триаж)")
	format := fs.String("format", "pdf", "pdf | md")
	out := fs.String("out", "", "файл отчёта (для pdf обязателен)")
	title := fs.String("title", "Отчёт о статическом анализе", "заголовок отчёта")
	customer := fs.String("customer", "", "заказчик или проект (необязательно)")
	confidential := fs.Bool("confidential", true, "пометка «Конфиденциально» на обложке")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if *runDir == "" {
		return 2, fmt.Errorf("укажите -run")
	}
	r, err := runs.Load(*runDir)
	if err != nil {
		return 2, err
	}

	var q *quality.Metrics
	if *manifest != "" {
		m, err := quality.LoadManifest(*manifest)
		if err != nil {
			return 2, err
		}
		store, err := marking.Load(*marksPath)
		if err != nil {
			return 2, err
		}
		store.Apply(r.Findings)
		res := quality.Measure(m, r.Findings)
		res.Passed = res.FPRate <= 50 && res.FNRate <= 50
		res.PassedAfterTriage = res.Untriaged == 0 && res.FPRateAfterTriage <= 50 && res.FNRate <= 50
		q = &res
	}

	opt := report.Options{Title: *title, Customer: *customer, Confidential: *confidential}

	var dst *os.File
	if *out != "" {
		dst, err = os.Create(*out)
		if err != nil {
			return 2, fmt.Errorf("создать отчёт: %w", err)
		}
		defer dst.Close()
	} else {
		if *format == "pdf" {
			return 2, fmt.Errorf("для pdf нужен -out: бинарный отчёт не пишется в терминал")
		}
		dst = os.Stdout
	}

	switch *format {
	case "pdf":
		err = report.PDF(dst, r, q, opt)
	case "md", "markdown":
		err = report.Markdown(dst, r, q, opt)
	default:
		return 2, fmt.Errorf("неизвестный формат %q (pdf, md)", *format)
	}
	if err != nil {
		return 2, err
	}
	if *out != "" {
		fmt.Fprintf(os.Stderr, "отчёт: %s\n", *out)
	}
	return 0, nil
}
