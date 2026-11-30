package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

func TestUploadRun(t *testing.T) {
	var gotKind, gotAuth string
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKind = strings.TrimPrefix(r.URL.Path, "/api/v1/")
		gotAuth = r.Header.Get("Authorization")
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"x"}`))
	}))
	defer srv.Close()

	root := t.TempDir()
	run := runs.Run{Meta: runs.Meta{ID: "20260101T000000", Repo: "acme/app", Started: time.Now()},
		Findings: []sarif.Finding{{Analyzer: "gosec", RuleID: "G101", Severity: "high", File: "a.go", Line: 1, Message: "m"}}}
	if _, err := runs.Save(root, run); err != nil {
		t.Fatal(err)
	}
	env := []string{"CABINET_URL=" + srv.URL, "CABINET_TOKEN=secret"}
	old := os.Environ()
	os.Clearenv()
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		os.Setenv(k, v)
	}
	defer func() {
		os.Clearenv()
		for _, e := range old {
			k, v, _ := strings.Cut(e, "=")
			os.Setenv(k, v)
		}
	}()

	code, err := cmdUpload([]string{"-kind", "run", "-path", root})
	if err != nil || code != 0 {
		t.Fatalf("upload: code %d, err %v", code, err)
	}
	if gotKind != "runs" || gotAuth != "Bearer secret" {
		t.Fatalf("kind %q, auth %q", gotKind, gotAuth)
	}
	var payload runs.Run
	if err := json.Unmarshal(got, &payload); err != nil {
		t.Fatalf("тело не JSON запуска: %v", err)
	}
	if payload.Meta.ID != "20260101T000000" || len(payload.Findings) != 1 {
		t.Errorf("запуск передан неверно: %+v", payload.Meta)
	}
}

func TestUploadSCAAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "sca.json")
	if err := os.WriteFile(file, []byte(`{"vulnerable":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := cmdUpload([]string{"-kind", "sca", "-path", file, "-url", srv.URL, "-token", "t"}); err != nil || code != 0 {
		t.Fatalf("sca: code %d, err %v", code, err)
	}
	if code, err := cmdUpload([]string{"-kind", "bad", "-path", file, "-url", srv.URL, "-token", "t"}); err == nil || code != 2 {
		t.Errorf("плохой kind: code %d, err %v", code, err)
	}
	if code, err := cmdUpload([]string{"-kind", "sca", "-path", file}); err == nil || code != 2 {
		t.Errorf("без url/token: code %d, err %v", code, err)
	}
}
