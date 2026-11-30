package cabinet

import (
	"encoding/json"
	"time"

	"code.sarnas.ru/sgate/internal/sarif"
)

// DASTReport — последний отчёт DAST по проекту (passive + матрица ролей).
type DASTReport struct {
	Project        string               `json:"project"`
	Updated        time.Time            `json:"updated"`
	Scanners       []string             `json:"scanners,omitempty"`
	ScannerUpdated map[string]time.Time `json:"scanner_updated,omitempty"`
	Findings       []sarif.Finding      `json:"findings"`
}

// DASTStats — сводка для страницы проекта.
type DASTStats struct {
	Total    int
	Critical int
	High     int
	Medium   int
	Low      int
	ATHZ     bool
	Scanners []string
	Updated  time.Time
}

// Stats считает сводку DAST-отчёта.
func (r DASTReport) Stats() DASTStats {
	st := DASTStats{Total: len(r.Findings), Scanners: r.Scanners, Updated: r.Updated}
	for _, f := range r.Findings {
		switch normalize(f.Severity) {
		case "critical":
			st.Critical++
		case "high":
			st.High++
		case "medium":
			st.Medium++
		case "low":
			st.Low++
		}
	}
	for _, s := range r.Scanners {
		if s == "authz" {
			st.ATHZ = true
		}
	}
	return st
}

// ParseDAST принимает либо массив находок, либо объект
// {"scanners": [...], "findings": [...]}.
func ParseDAST(raw []byte) (DASTReport, error) {
	var rep DASTReport
	if err := json.Unmarshal(raw, &rep); err == nil && rep.Findings != nil {
		return rep, nil
	}
	var findings []sarif.Finding
	if err := json.Unmarshal(raw, &findings); err != nil {
		return DASTReport{}, err
	}
	return DASTReport{Findings: findings}, nil
}

// MergeDAST объединяет отчёты по сканерам: новый отчёт заменяет находки
// только тех сканеров, которые в нём есть. Иначе прогон ZAP по одному
// стенду обнулял бы статус authz/anon/brute, которые в нём не участвовали.
func MergeDAST(prev, next DASTReport) DASTReport {
	incoming := map[string]bool{}
	for _, s := range next.Scanners {
		incoming[s] = true
	}
	for _, f := range next.Findings {
		incoming[f.Analyzer] = true
	}
	out := DASTReport{
		Project:        next.Project,
		Updated:        next.Updated,
		Scanners:       append([]string(nil), prev.Scanners...),
		ScannerUpdated: map[string]time.Time{},
	}
	for k, v := range prev.ScannerUpdated {
		out.ScannerUpdated[k] = v
	}
	for _, s := range next.Scanners {
		if !containsString(out.Scanners, s) {
			out.Scanners = append(out.Scanners, s)
		}
	}
	for _, f := range prev.Findings {
		if !incoming[f.Analyzer] {
			out.Findings = append(out.Findings, f)
		}
	}
	out.Findings = append(out.Findings, next.Findings...)
	if !next.Updated.IsZero() {
		for s := range incoming {
			out.ScannerUpdated[s] = next.Updated
		}
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
