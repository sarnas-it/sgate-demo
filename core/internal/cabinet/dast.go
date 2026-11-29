package cabinet

import (
	"encoding/json"
	"time"

	"code.sarnas.ru/sgate/internal/sarif"
)

// DASTReport — последний отчёт DAST по проекту (passive + матрица ролей).
type DASTReport struct {
	Project  string          `json:"project"`
	Updated  time.Time       `json:"updated"`
	Scanners []string        `json:"scanners,omitempty"`
	Findings []sarif.Finding `json:"findings"`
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
