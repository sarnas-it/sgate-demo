package dast

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"code.sarnas.ru/sgate/internal/sarif"
)

func TestStandardsForKnownRules(t *testing.T) {
	cases := map[string]string{
		"authz-matrix":        "WSTG-ATHZ-04",
		"anon-open-endpoint":  "WSTG-ATHZ-02",
		"brute-no-lockout":    "WSTG-ATHN-03",
		"brute-weak-password": "WSTG-ATHN-07",
	}
	for rule, want := range cases {
		refs := StandardsFor(rule)
		if !contains(refs.WSTG, want) {
			t.Errorf("%s: нет %s в %v", rule, want, refs.WSTG)
		}
		if len(refs.ASVS) == 0 || len(refs.CWE) == 0 || len(refs.Top10) == 0 {
			t.Errorf("%s: неполная привязка: %+v", rule, refs)
		}
	}
	if !StandardsFor("unknown-rule").Empty() {
		t.Error("неизвестное правило не должно получать привязку")
	}
}

func TestAnnotateFillsRefs(t *testing.T) {
	findings := []sarif.Finding{
		{RuleID: "authz-matrix", Analyzer: "authz"},
		{RuleID: "unknown", Analyzer: "x"},
	}
	Annotate(findings)
	if findings[0].Refs == nil || !contains(findings[0].Refs.WSTG, "WSTG-ATHZ-04") {
		t.Fatalf("привязка не проставлена: %+v", findings[0].Refs)
	}
	if findings[1].Refs != nil {
		t.Error("неизвестному правилу привязка не нужна")
	}
}

func TestChecklistStatuses(t *testing.T) {
	items := Checklist(nil, []string{"passive-wstg", "authz", "anon-access", "brute-force"})
	byID := map[string]ChecklistItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	for _, id := range []string{"WSTG-ATHZ-04", "WSTG-ATHZ-02", "WSTG-ATHN-03", "WSTG-ATHN-07", "WSTG-CONF-02"} {
		if byID[id].Status != "проверено" {
			t.Errorf("%s: статус %q, ожидалось «проверено»", id, byID[id].Status)
		}
	}
	if byID["WSTG-INPV-01"].Status != "не проверено" {
		t.Errorf("INPV не должен считаться проверенным: %q", byID["WSTG-INPV-01"].Status)
	}
	if byID["WSTG-ATHZ-03"].Count != 0 {
		t.Errorf("ATHZ-03 не должен считать чужие находки: %d", byID["WSTG-ATHZ-03"].Count)
	}
	if byID["WSTG-ATHZ-03"].Status != "частично" {
		t.Errorf("ATHZ-03 должен быть «частично»: %q", byID["WSTG-ATHZ-03"].Status)
	}

	// Находка переводит пункт в «находки» и считается по правилу.
	items = Checklist([]sarif.Finding{{RuleID: "anon-open-endpoint", Analyzer: "anon-access"}}, nil)
	for _, it := range items {
		if it.ID == "WSTG-ATHZ-02" {
			if it.Status != "находки" || it.Count != 1 {
				t.Errorf("ATHZ-02: %q, находок %d", it.Status, it.Count)
			}
		}
	}
}

func TestWriteChecklist(t *testing.T) {
	items := Checklist(nil, []string{"authz"})
	var b bytes.Buffer
	if err := WriteChecklist(&b, "http://127.0.0.1:18090", items); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"Чек-лист DAST (OWASP WSTG v4.2)", "http://127.0.0.1:18090", "WSTG-ATHZ-04", "не заменяет"} {
		if !strings.Contains(out, want) {
			t.Errorf("в чек-листе нет %q", want)
		}
	}
}

func TestPassiveFindingsGetRefs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			_, _ = w.Write([]byte("APP_ENV=prod\nDB_PASSWORD=secret\n"))
		default:
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1"})
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	s := &Scope{Target: srv.URL, AllowedHosts: []string{"127.0.0.1"}, MaxRPS: 50}
	findings, err := PassiveScan(context.Background(), srv.Client(), s)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("ожидались находки на стенде без заголовков")
	}
	for _, f := range findings {
		if f.Refs == nil {
			t.Errorf("%s: нет привязки к стандартам", f.RuleID)
		}
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestStandardsHelpURI(t *testing.T) {
	findings := []sarif.Finding{{RuleID: "authz-matrix", Analyzer: "authz"}}
	Annotate(findings)
	uri := findings[0].Refs.HelpURI
	if !strings.HasSuffix(uri, "05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References/") {
		t.Errorf("helpUri неверен: %q", uri)
	}
	// Уже сохранённая привязка без ссылки дополняется, а не игнорируется.
	stale := []sarif.Finding{{RuleID: "authz-matrix", Refs: &sarif.Refs{WSTG: []string{"WSTG-ATHZ-04"}}}}
	Annotate(stale)
	if stale[0].Refs.HelpURI == "" {
		t.Error("helpUri не дополнен у существующей привязки")
	}
	if got := WSTGURL("WSTG-NOPE-99"); got != "" {
		t.Errorf("неизвестный пункт не должен давать ссылку: %q", got)
	}
	for rule := range ruleStandards {
		for _, id := range StandardsFor(rule).WSTG {
			if WSTGURL(id) == "" {
				t.Errorf("%s: нет ссылки для %s", rule, id)
			}
		}
	}
}
