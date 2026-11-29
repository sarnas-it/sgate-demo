package sarif

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteRoundTrip(t *testing.T) {
	findings := []Finding{
		{Analyzer: "semgrep", RuleID: "r1", Severity: "high", Message: "m1", File: "a.go", Line: 3, Fingerprint: "fp1"},
		{Analyzer: "bandit", RuleID: "B602", Severity: "medium", Message: "m2", File: "app.py", Line: 5, Baseline: true},
	}
	var buf bytes.Buffer
	if err := Write(&buf, findings, "SGATE"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "out.sarif")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Parse(path, "sgate")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("findings = %d", len(got))
	}
	if got[0].Severity != "high" || got[0].File != "a.go" || got[0].Line != 3 {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].Severity != "medium" || got[1].Line != 5 {
		t.Errorf("second = %+v", got[1])
	}
}

// DAST-находка уходит в GitHub Security с тегами стандартов и ссылкой на
// пункт WSTG: по тегам работают фильтры CWE/Top10 в code scanning.
func TestWriteStandardsTags(t *testing.T) {
	findings := []Finding{{
		Analyzer: "authz", RuleID: "authz-matrix", Severity: "high",
		Message: "IDOR", File: "http://demo/api/projects/2", Line: 1,
		Refs: &Refs{
			WSTG: []string{"WSTG-ATHZ-04"}, ASVS: []string{"V8.2.2"},
			CWE: []string{"CWE-639"}, Top10: []string{"A01:2021"},
			HelpURI: "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References/",
		},
	}}
	var buf bytes.Buffer
	if err := Write(&buf, findings, "SGATE-DAST"); err != nil {
		t.Fatal(err)
	}
	raw := buf.String()
	for _, want := range []string{
		`"helpUri"`, "05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References",
		`"external/cwe/cwe-639"`, `"owasp-top10-2021/A01"`, `"wstg/ATHZ-04"`, `"asvs/V8.2.2"`,
		`"wstg"`, `"top10"`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("в SARIF нет %q:\n%s", want, raw)
		}
	}
}

// DAST-находка не имеет файла в репозитории: URI должен быть относительным,
// иначе GitHub code scanning отвергает весь SARIF.
func TestWriteDastURI(t *testing.T) {
	findings := []Finding{{
		Analyzer: "authz", RuleID: "authz-matrix", Severity: "high", Message: "IDOR",
		File: "http://demo.local/api/projects/2?x=1", Line: 1, Fingerprint: "fp",
	}}
	var buf bytes.Buffer
	if err := Write(&buf, findings, "SGATE-DAST"); err != nil {
		t.Fatal(err)
	}
	raw := buf.String()
	if strings.Contains(raw, `"uri": "http`) {
		t.Fatalf("абсолютный URL в artifactLocation:\n%s", raw)
	}
	if !strings.Contains(raw, `"uri": "dast/demo.local/api/projects/2"`) {
		t.Errorf("ожидался относительный псевдопуть, получено:\n%s", raw)
	}
}
