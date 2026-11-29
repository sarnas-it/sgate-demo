package cabinet

import "time"

// SCAReport — последний отчёт Deps по проекту (уязвимые зависимости).
type SCAReport struct {
	Project    string       `json:"project"`
	Updated    time.Time    `json:"updated"`
	Checked    int          `json:"checked"`
	Files      []string     `json:"files,omitempty"`
	Vulnerable []SCAPackage `json:"vulnerable"`
}

// SCAPackage — уязвимый пакет и его advisories.
type SCAPackage struct {
	Ecosystem  string        `json:"ecosystem"`
	Name       string        `json:"name"`
	Version    string        `json:"version"`
	Files      []string      `json:"files,omitempty"`
	Advisories []SCAAdvisory `json:"advisories"`
}

// SCAAdvisory — одна уязвимость пакета.
type SCAAdvisory struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"`
	Summary  string   `json:"summary"`
	Fixed    []string `json:"fixed,omitempty"`
}

// SCAStats — сводка для списка проектов.
type SCAStats struct {
	ProjectID  string
	Project    string
	Checked    int
	Packages   int
	Critical   int
	High       int
	Medium     int
	Low        int
	Updated    time.Time
	WorstLevel string
}

// Stats считает сводку по отчёту.
func (r SCAReport) Stats() SCAStats {
	st := SCAStats{Project: r.Project, Checked: r.Checked, Packages: len(r.Vulnerable), Updated: r.Updated}
	for _, p := range r.Vulnerable {
		for _, a := range p.Advisories {
			switch normalizeSCA(a.Severity) {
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
	}
	switch {
	case st.Critical > 0:
		st.WorstLevel = "critical"
	case st.High > 0:
		st.WorstLevel = "high"
	case st.Medium > 0:
		st.WorstLevel = "medium"
	case st.Low > 0:
		st.WorstLevel = "low"
	}
	return st
}

func normalizeSCA(s string) string {
	switch s {
	case "CRITICAL", "critical":
		return "critical"
	case "HIGH", "high":
		return "high"
	case "MODERATE", "MEDIUM", "medium":
		return "medium"
	case "LOW", "low":
		return "low"
	default:
		return ""
	}
}
