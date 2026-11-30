package cabinet

import (
	"fmt"
	"sort"
)

// Plan — тариф: что входит и сколько стоит. Лимиты применяются к проекту:
// один проект = один клиент/продукт.
type Plan struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PriceMonth int64  `json:"price_month"` // рубли в месяц, 0 — бесплатно
	Users      int    `json:"users"`       // максимум пользователей с доступом к проекту
	RunsPerDay int    `json:"runs_per_day"`
	RetDays    int    `json:"retention_days"`
	RetRuns    int    `json:"retention_runs"`
	SCA        bool   `json:"sca"`
	DAST       bool   `json:"dast"`
	Note       string `json:"note,omitempty"`
}

// plans — тарифная сетка. Меняется кодом: цена и лимиты должны быть
// версионированы вместе с продуктом, а не редактироваться в проде.
var plans = []Plan{
	{
		ID: "pilot", Name: "Пилот", PriceMonth: 0,
		Users: 5, RunsPerDay: 50, RetDays: 90, RetRuns: 50,
		SCA: true, DAST: true,
		Note: "первый клиент, 30 дней; продлевается вручную",
	},
	{
		ID: "team", Name: "Команда", PriceMonth: 9900,
		Users: 10, RunsPerDay: 200, RetDays: 180, RetRuns: 100,
		SCA: true, DAST: true,
	},
	{
		ID: "business", Name: "Бизнес", PriceMonth: 29900,
		Users: 30, RunsPerDay: 1000, RetDays: 365, RetRuns: 500,
		SCA: true, DAST: true,
		Note: "выделенный разбор находок и приоритетная поддержка — по договору",
	},
}

// DefaultPlan — тариф, если проект создан без выбора.
const DefaultPlan = "pilot"

// LookupPlan возвращает тариф по коду.
func LookupPlan(id string) (Plan, bool) {
	for _, p := range plans {
		if p.ID == id {
			return p, true
		}
	}
	return Plan{}, false
}

// Plans — тарифная сетка по возрастанию цены.
func Plans() []Plan {
	out := append([]Plan(nil), plans...)
	sort.Slice(out, func(i, j int) bool { return out[i].PriceMonth < out[j].PriceMonth })
	return out
}

// PlanFor возвращает тариф проекта; неизвестный код — ошибка, а не «безлимит».
func PlanFor(p Project) (Plan, error) {
	id := p.Plan
	if id == "" {
		id = DefaultPlan
	}
	plan, ok := LookupPlan(id)
	if !ok {
		return Plan{}, fmt.Errorf("неизвестный тариф %q", id)
	}
	return plan, nil
}
