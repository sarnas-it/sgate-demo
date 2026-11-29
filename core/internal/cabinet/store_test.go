package cabinet

import (
	"testing"
	"time"

	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

func sampleRun(id string, started time.Time) runs.Run {
	return runs.Run{
		Meta: runs.Meta{
			ID:        id,
			Repo:      "github.com/acme/app",
			Commit:    "abc1234",
			Config:    "analyzers.yaml",
			Started:   started,
			Analyzers: []string{"gosec", "ssa"},
			Coverage:  map[string]int{"gosec": 42, "ssa": 40},
		},
		Findings: []sarif.Finding{
			{Analyzer: "ssa", RuleID: "sgate-ssa-taint-sql", Severity: "high",
				Message: "SQL-инъекция", File: "internal/db.go", Line: 10, GOSTType: "6.3а"},
			{Analyzer: "gosec", RuleID: "G304", Severity: "medium",
				Message: "file inclusion", File: "cmd/tool.go", Line: 12},
		},
	}
}

func TestFileStoreSaveListGet(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	older := sampleRun("20261101T100000", time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC))
	newer := sampleRun("20261102T100000", time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC))
	if _, err := store.Save(older); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(newer); err != nil {
		t.Fatal(err)
	}

	list, err := store.List(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Meta.ID != newer.Meta.ID {
		t.Fatalf("порядок запусков неверный: %+v", list)
	}

	got, err := store.Get(newer.Meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 2 || got.Meta.Repo != "github.com/acme/app" {
		t.Fatalf("запуск прочитан неверно: %+v", got)
	}
}

func TestFileStoreRejectsBadIDAndIsIdempotent(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bad := sampleRun("../escape", time.Now())
	if _, err := store.Save(bad); err == nil {
		t.Fatal("id с '..' должен отвергаться")
	}

	run := sampleRun("same-id", time.Now())
	if _, err := store.Save(run); err != nil {
		t.Fatal(err)
	}
	run.Meta.Failed = []string{"gosec"}
	if _, err := store.Save(run); err != nil {
		t.Fatal(err)
	}
	list, err := store.List(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("повторная отправка должна перезаписывать: %d запусков", len(list))
	}
	if len(list[0].Meta.Failed) != 1 {
		t.Fatalf("перезапись не применилась: %+v", list[0].Meta)
	}
}

func TestGetMissing(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get("nope"); err != ErrNotFound {
		t.Fatalf("ожидался ErrNotFound, получено %v", err)
	}
}
