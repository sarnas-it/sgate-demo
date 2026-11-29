package cabinet

import (
	"strings"
	"testing"

	"code.sarnas.ru/sgate/internal/sarif"
)

func TestDescribeUsesRussianSummaries(t *testing.T) {
	cases := []struct {
		name string
		f    sarif.Finding
		want string
	}{
		{"bandit", sarif.Finding{Analyzer: "bandit", RuleID: "B404"}, "subprocess"},
		{"bandit-subprocess", sarif.Finding{Analyzer: "bandit", RuleID: "B603"}, "внешнего процесса"},
		{"gosec", sarif.Finding{Analyzer: "gosec", RuleID: "G304"}, "Путь"},
		{"ssa", sarif.Finding{Analyzer: "ssa", RuleID: "sgate-ssa-taint-sql"}, "SQL"},
		{"explicit", sarif.Finding{Analyzer: "x", RuleID: "X1", Description: "Своё описание"}, "Своё описание"},
		{"unknown", sarif.Finding{Analyzer: "x", RuleID: "X2"}, "Требует проверки"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Describe(tc.f)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("Describe = %q, ожидалось вхождение %q", got, tc.want)
			}
		})
	}
}

func TestCodeURL(t *testing.T) {
	sha := "25a69d88a7bf0123456789abcdef0123456789ab"
	cases := []struct {
		repo, commit, file string
		line               int
		want               string
	}{
		{"sarnas-it/sgate-demo", sha, "scripts/real-cve-corpus.py", 44,
			"https://github.com/sarnas-it/sgate-demo/blob/" + sha + "/scripts/real-cve-corpus.py#L44"},
		{"/home/user/repo", sha, "a.go", 1, ""},
		{"sarnas-it/sgate-demo", "", "a.go", 1, ""},
		{"sarnas-it/sgate-demo", sha, "../etc/passwd", 1, ""},
	}
	for _, tc := range cases {
		if got := codeURL(tc.repo, tc.commit, tc.file, tc.line); got != tc.want {
			t.Errorf("codeURL(%q,%q,%q,%d) = %q, ожидалось %q", tc.repo, tc.commit, tc.file, tc.line, got, tc.want)
		}
	}
}

func TestExplain(t *testing.T) {
	cases := []struct {
		name, why, fix string
		f              sarif.Finding
	}{
		{"bandit-b404", "аргументы", "принятое", sarif.Finding{Analyzer: "bandit", RuleID: "B404"}},
		{"ssa-sql", "SQL", "параметр", sarif.Finding{Analyzer: "ssa", RuleID: "sgate-ssa-taint-sql"}},
		{"ssrf", "SSRF", "allowlist", sarif.Finding{Analyzer: "ssa", RuleID: "sgate-ssa-taint-ssrf"}},
		{"unknown", "небезопасна", "Проверьте", sarif.Finding{Analyzer: "x", RuleID: "X9"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			why, fix := Explain(tc.f)
			if !strings.Contains(why, tc.why) {
				t.Errorf("why = %q, ожидалось %q", why, tc.why)
			}
			if !strings.Contains(fix, tc.fix) {
				t.Errorf("fix = %q, ожидалось %q", fix, tc.fix)
			}
		})
	}
}
