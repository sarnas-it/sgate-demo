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
