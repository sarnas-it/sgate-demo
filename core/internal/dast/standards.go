// Привязка правил DAST к внешним стандартам и чек-лист пентестера.
//
// Стандарты выбраны те, по которым реально отчитываются заказчику:
//   - OWASP WSTG v4.2 — что именно проверялось (пункты WSTG-*);
//   - OWASP ASVS 5.0 — какое требование нарушено (V*);
//   - OWASP Top 10 2021 — категория риска (A01…A10);
//   - CWE — класс ошибки для трекера и SARIF.
package dast

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"code.sarnas.ru/sgate/internal/sarif"
)

// ruleStandards — правило сканера → стандарты. Один пункт WSTG может
// покрываться несколькими правилами и наоборот.
var ruleStandards = map[string]sarif.Refs{
	"authz-matrix": {
		WSTG:  []string{"WSTG-ATHZ-04", "WSTG-ATHZ-03"},
		ASVS:  []string{"V8.2.2", "V8.2.1"},
		CWE:   []string{"CWE-639", "CWE-284"},
		Top10: []string{"A01:2021"},
	},
	"anon-open-endpoint": {
		WSTG:  []string{"WSTG-ATHZ-02"},
		ASVS:  []string{"V8.2.1"},
		CWE:   []string{"CWE-306", "CWE-862"},
		Top10: []string{"A01:2021"},
	},
	"brute-weak-password": {
		WSTG:  []string{"WSTG-ATHN-07"},
		ASVS:  []string{"V6.2.4"},
		CWE:   []string{"CWE-521"},
		Top10: []string{"A07:2021"},
	},
	"brute-no-lockout": {
		WSTG:  []string{"WSTG-ATHN-03"},
		ASVS:  []string{"V6.3.1"},
		CWE:   []string{"CWE-307"},
		Top10: []string{"A07:2021"},
	},
	"passive-csp": {
		WSTG:  []string{"WSTG-CONF-02"},
		ASVS:  []string{"V3.4.3"},
		CWE:   []string{"CWE-693"},
		Top10: []string{"A05:2021"},
	},
	"passive-xfo": {
		WSTG:  []string{"WSTG-CONF-02"},
		ASVS:  []string{"V3.4.6"},
		CWE:   []string{"CWE-1021"},
		Top10: []string{"A05:2021"},
	},
	"passive-nosniff": {
		WSTG:  []string{"WSTG-CONF-02"},
		ASVS:  []string{"V3.4.4"},
		CWE:   []string{"CWE-693"},
		Top10: []string{"A05:2021"},
	},
	"passive-referrer": {
		WSTG:  []string{"WSTG-CONF-02"},
		ASVS:  []string{"V3.4.5"},
		CWE:   []string{"CWE-200"},
		Top10: []string{"A05:2021"},
	},
	"passive-permissions": {
		WSTG:  []string{"WSTG-CONF-02"},
		ASVS:  []string{"V3.4"},
		CWE:   []string{"CWE-693"},
		Top10: []string{"A05:2021"},
	},
	"passive-hsts": {
		WSTG:  []string{"WSTG-CONF-07"},
		ASVS:  []string{"V3.4.1"},
		CWE:   []string{"CWE-319"},
		Top10: []string{"A02:2021"},
	},
	"passive-server": {
		WSTG:  []string{"WSTG-INFO-02"},
		ASVS:  []string{"V13.4.6"},
		CWE:   []string{"CWE-200"},
		Top10: []string{"A05:2021"},
	},
	"passive-powered": {
		WSTG:  []string{"WSTG-INFO-02"},
		ASVS:  []string{"V13.4.6"},
		CWE:   []string{"CWE-200"},
		Top10: []string{"A05:2021"},
	},
	"passive-cookie-secure": {
		WSTG:  []string{"WSTG-SESS-02"},
		ASVS:  []string{"V3.3"},
		CWE:   []string{"CWE-614"},
		Top10: []string{"A05:2021"},
	},
	"passive-env": {
		WSTG:  []string{"WSTG-CONF-04"},
		ASVS:  []string{"V13.4"},
		CWE:   []string{"CWE-538"},
		Top10: []string{"A05:2021"},
	},
	"passive-git": {
		WSTG:  []string{"WSTG-CONF-04"},
		ASVS:  []string{"V13.4"},
		CWE:   []string{"CWE-527"},
		Top10: []string{"A05:2021"},
	},
	"passive-phpinfo": {
		WSTG:  []string{"WSTG-CONF-02"},
		ASVS:  []string{"V13.4.2"},
		CWE:   []string{"CWE-200"},
		Top10: []string{"A05:2021"},
	},
	"passive-server-status": {
		WSTG:  []string{"WSTG-CONF-05"},
		ASVS:  []string{"V13.4.5"},
		CWE:   []string{"CWE-200"},
		Top10: []string{"A05:2021"},
	},
	"passive-cookie-httponly": {
		WSTG:  []string{"WSTG-SESS-02"},
		ASVS:  []string{"V3.3.4"},
		CWE:   []string{"CWE-1004"},
		Top10: []string{"A05:2021"},
	},
}

// wstgURLs — ссылки на пункты WSTG v4.2 (пути сверены с деревом
// OWASP/wstg тега v4.2). Нужны для helpUri в SARIF и для читаемости.
var wstgURLs = map[string]string{
	"WSTG-INFO-02": "01-Information_Gathering/02-Fingerprint_Web_Server",
	"WSTG-CONF-02": "02-Configuration_and_Deployment_Management_Testing/02-Test_Application_Platform_Configuration",
	"WSTG-CONF-04": "02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
	"WSTG-CONF-05": "02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces",
	"WSTG-CONF-07": "02-Configuration_and_Deployment_Management_Testing/07-Test_HTTP_Strict_Transport_Security",
	"WSTG-ATHN-03": "04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism",
	"WSTG-ATHN-07": "04-Authentication_Testing/07-Testing_for_Weak_Password_Policy",
	"WSTG-ATHZ-02": "05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema",
	"WSTG-ATHZ-03": "05-Authorization_Testing/03-Testing_for_Privilege_Escalation",
	"WSTG-ATHZ-04": "05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References",
	"WSTG-SESS-02": "06-Session_Management_Testing/02-Testing_for_Cookies_Attributes",
	"WSTG-INPV-01": "07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting",
	"WSTG-ERRH-01": "08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling",
	"WSTG-BUSL-01": "10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation",
	"WSTG-CLNT-01": "11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting",
	"WSTG-APIT-01": "12-API_Testing/01-Testing_GraphQL",
}

const wstgBase = "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/"

// WSTGURL возвращает ссылку на пункт WSTG или пустую строку.
func WSTGURL(id string) string {
	if p, ok := wstgURLs[id]; ok {
		return wstgBase + p + "/"
	}
	return ""
}

// StandardsFor возвращает привязку правила к стандартам.
func StandardsFor(rule string) sarif.Refs {
	return ruleStandards[rule]
}

// Annotate проставляет привязки к стандартам всем находкам, у которых их нет.
func Annotate(findings []sarif.Finding) {
	for i := range findings {
		if findings[i].Refs != nil {
			// Привязка уже есть (например, пришла из JSON сканера), но
			// ссылку могли не заполнить — дополняем, не трогая остальное.
			if findings[i].Refs.HelpURI == "" && len(findings[i].Refs.WSTG) > 0 {
				r := *findings[i].Refs
				r.HelpURI = WSTGURL(r.WSTG[0])
				findings[i].Refs = &r
			}
			continue
		}
		if refs := StandardsFor(findings[i].RuleID); !refs.Empty() {
			r := refs
			if len(r.WSTG) > 0 {
				r.HelpURI = WSTGURL(r.WSTG[0])
			}
			findings[i].Refs = &r
		}
	}
}

// ChecklistItem — один пункт WSTG в чек-листе пентестера.
type ChecklistItem struct {
	ID        string   // WSTG-ATHZ-04
	Title     string   // человеческое название
	Status    string   // находки | проверено | частично | не проверено
	Count     int      // сколько находок по этому пункту
	Rules     []string // правила, которые закрывают пункт
	Analyzers []string // сканеры, которые его проверяют
	Note      string   // ограничение или пояснение
	Partial   bool     // пункт проверяется только частично
	Manual    bool     // автоматической проверки нет
	Command   string   // команда запуска и загрузки результата
}

// Checklist строит чек-лист по находкам и списку запущенных сканеров.
// Пункт «проверено» означает, что сканер отработал и отклонений не нашёл;
// это не гарантия отсутствия уязвимости — ограничения в Note.
func Checklist(findings []sarif.Finding, scanners []string) []ChecklistItem {
	ran := map[string]bool{}
	for _, s := range scanners {
		ran[s] = true
	}
	for _, f := range findings {
		ran[f.Analyzer] = true
	}
	count := map[string]int{}
	for _, f := range findings {
		count[f.RuleID]++
	}
	items := []ChecklistItem{
		{
			ID: "WSTG-INFO-02", Title: "Отпечаток веб-сервера",
			Rules:     []string{"passive-server", "passive-powered"},
			Analyzers: []string{"passive-wstg"}, Command: "sgatedast passive -scope dast/scope.example.yaml -cabinet-out /tmp/passive.json && scripts/cabinet-upload.sh dast /tmp/passive.json",
			Note: "версии в заголовках; полная инвентаризация — вручную",
		},
		{
			ID: "WSTG-CONF-02", Title: "Конфигурация платформы: заголовки безопасности",
			Rules:     []string{"passive-csp", "passive-xfo", "passive-nosniff", "passive-referrer", "passive-permissions"},
			Analyzers: []string{"passive-wstg"}, Command: "sgatedast passive -scope dast/scope.example.yaml -cabinet-out /tmp/passive.json && scripts/cabinet-upload.sh dast /tmp/passive.json",
		},
		{
			ID: "WSTG-CONF-07", Title: "HSTS",
			Rules: []string{"passive-hsts"}, Analyzers: []string{"passive-wstg"}, Command: "sgatedast passive -scope dast/scope.example.yaml -cabinet-out /tmp/passive.json && scripts/cabinet-upload.sh dast /tmp/passive.json",
		},
		{
			ID: "WSTG-CONF-04", Title: "Служебные и забытые файлы",
			Rules: []string{"passive-env", "passive-git"}, Analyzers: []string{"passive-wstg"}, Command: "sgatedast passive -scope dast/scope.example.yaml -cabinet-out /tmp/passive.json && scripts/cabinet-upload.sh dast /tmp/passive.json",
			Note: "проверяются типовые пути (.env, .git); полный перебор файлов — feroxbuster",
		},
		{
			ID: "WSTG-CONF-05", Title: "Админ-интерфейсы и диагностика",
			Rules: []string{"passive-server-status", "passive-phpinfo"}, Analyzers: []string{"passive-wstg"}, Command: "sgatedast passive -scope dast/scope.example.yaml -cabinet-out /tmp/passive.json && scripts/cabinet-upload.sh dast /tmp/passive.json",
			Note: "типовые пути; инвентаризация админок — вручную",
		},
		{
			ID: "WSTG-ATHN-03", Title: "Ограничение попыток входа",
			Rules: []string{"brute-no-lockout"}, Analyzers: []string{"brute-force"}, Command: "DAST_CONFIRM=1 sgatedast brute -config dast/brute.example.yaml -cabinet-out /tmp/brute.json && scripts/cabinet-upload.sh dast /tmp/brute.json",
		},
		{
			ID: "WSTG-ATHN-07", Title: "Политика паролей",
			Rules: []string{"brute-weak-password"}, Analyzers: []string{"brute-force"}, Command: "DAST_CONFIRM=1 sgatedast brute -config dast/brute.example.yaml -cabinet-out /tmp/brute.json && scripts/cabinet-upload.sh dast /tmp/brute.json",
			Note: "проверяется вход с паролями из списка; политика смены — вручную",
		},
		{
			ID: "WSTG-ATHZ-02", Title: "Обход схемы авторизации",
			Rules: []string{"anon-open-endpoint"}, Analyzers: []string{"anon-access"}, Command: "DAST_CONFIRM=1 sgatedast anon -config dast/anon.example.yaml -cabinet-out /tmp/anon.json && scripts/cabinet-upload.sh dast /tmp/anon.json",
			Note: "ручки из списка и найденные обходом; скрытые маршруты SPA — вручную",
		},
		{
			ID: "WSTG-ATHZ-03", Title: "Повышение привилегий",
			Analyzers: []string{"authz"}, Partial: true, Command: "sgatedast authz -matrix dast/authz/tasktracker.example.yaml -cabinet-out /tmp/authz.json && scripts/cabinet-upload.sh dast /tmp/authz.json",
			Note: "вертикальный доступ проверяется теми же сценариями матрицы; отдельного счётчика нет",
		},
		{
			ID: "WSTG-ATHZ-04", Title: "IDOR (доступ к чужим объектам)",
			Rules: []string{"authz-matrix"}, Analyzers: []string{"authz"}, Command: "sgatedast authz -matrix dast/authz/tasktracker.example.yaml -cabinet-out /tmp/authz.json && scripts/cabinet-upload.sh dast /tmp/authz.json",
		},
		{
			ID: "WSTG-SESS-02", Title: "Атрибуты cookie",
			Rules:     []string{"passive-cookie-secure", "passive-cookie-httponly"},
			Analyzers: []string{"passive-wstg"}, Command: "sgatedast passive -scope dast/scope.example.yaml -cabinet-out /tmp/passive.json && scripts/cabinet-upload.sh dast /tmp/passive.json",
		},
		{
			ID: "WSTG-INPV-01", Title: "Отражённые XSS и инъекции", Manual: true,
			Note: "нужны активные payload'ы по согласованному стенду",
		},
		{
			ID: "WSTG-ERRH-01", Title: "Обработка ошибок", Manual: true,
			Note: "нужны намеренно сломанные запросы",
		},
		{
			ID: "WSTG-BUSL-01", Title: "Бизнес-логика", Manual: true,
			Note: "нужны сценарии и тестовые данные заказчика",
		},
		{
			ID: "WSTG-CLNT-01", Title: "Клиентская часть (DOM-XSS, postMessage)", Manual: true,
			Note: "нужен браузерный crawl",
		},
		{
			ID: "WSTG-APIT-01", Title: "API",
			Analyzers: []string{"zap-baseline", "zap-full", "nuclei", "feroxbuster"}, Partial: true, Command: "sgatedast scan -scope dast/scope.example.yaml -scanners dast/scanners.yaml -id zap-baseline -out dast/out -confirm",
			Note: "пути и схемы; права — только по согласованному описанию API",
		},
	}
	item := func(i int) *ChecklistItem { return &items[i] }
	for i := range items {
		it := item(i)
		for _, rule := range it.Rules {
			it.Count += count[rule]
		}
		wasRun := false
		for _, a := range it.Analyzers {
			if ran[a] {
				wasRun = true
				break
			}
		}
		switch {
		case it.Partial:
			it.Status = "частично"
		case it.Count > 0:
			it.Status = "находки"
		case wasRun:
			it.Status = "проверено"
		default:
			it.Status = "не проверено"
		}
	}
	return items
}

// Reason — колонка «ограничение» в шаблонах кабинета.
func (it ChecklistItem) Reason() string { return it.Note }

// ChecklistSummary считает итог по статусам.
func ChecklistSummary(items []ChecklistItem) (checked, partial, missing int) {
	for _, it := range items {
		switch it.Status {
		case "проверено":
			checked++
		case "частично", "находки":
			partial++
		case "не проверено":
			missing++
		}
	}
	return
}

// WriteChecklist пишет чек-лист в markdown: его можно отдать пентестеру
// вместе с находками — видно и что проверено, и что осталось руками.
func WriteChecklist(w io.Writer, target string, items []ChecklistItem) error {
	checked, partial, missing := ChecklistSummary(items)
	fmt.Fprintf(w, "# Чек-лист DAST (OWASP WSTG v4.2)\n\n")
	fmt.Fprintf(w, "Цель: %s\n\n", target)
	fmt.Fprintf(w, "Итог: проверено %d, частично/находки %d, не проверено %d.\n\n", checked, partial, missing)
	fmt.Fprintf(w, "| WSTG | Проверка | Статус | Находок | Ограничение |\n")
	fmt.Fprintf(w, "|---|---|---|---|---|\n")
	for _, it := range items {
		fmt.Fprintf(w, "| %s | %s | %s | %d | %s |\n", it.ID, md(it.Title), it.Status, it.Count, md(it.Note))
	}
	fmt.Fprintf(w, "\n## Чего чек-лист не заменяет\n\n")
	fmt.Fprintf(w, "- это не пентест: автоматические проверки покрывают только перечисленные пункты;\n")
	fmt.Fprintf(w, "- статус «проверено» — сканер отработал и отклонений не нашёл, а не гарантия защиты;\n")
	fmt.Fprintf(w, "- находки нужно подтвердить вручную: у каждой есть запрос и ответ (`evidence`).\n")
	return nil
}

// SortedRules — правила из каталога, по алфавиту (для документации/тестов).
func SortedRules() []string {
	out := make([]string, 0, len(ruleStandards))
	for r := range ruleStandards {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// RefLine — одна строка для отчёта и кабинета: «WSTG-… · ASVS … · CWE-…».
func RefLine(r *sarif.Refs) string {
	if r == nil {
		return ""
	}
	parts := make([]string, 0, 4)
	for _, group := range [][]string{r.WSTG, r.ASVS, r.CWE, r.Top10} {
		if len(group) > 0 {
			parts = append(parts, strings.Join(group, ", "))
		}
	}
	return strings.Join(parts, " · ")
}
