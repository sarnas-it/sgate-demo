package cabinet

import (
	"path/filepath"
	"strconv"
	"strings"

	"code.sarnas.ru/sgate/internal/gost"
	"code.sarnas.ru/sgate/internal/sarif"
)

// banditDescriptions — русские пояснения для правил Bandit: их нет в
// каталоге ГОСТ, а в UI код B603 без текста ничего не говорит.
var banditDescriptions = map[string]string{
	"B101": "Использование assert в рабочем коде: проверка отключается оптимизацией",
	"B102": "Выполнение кода через exec",
	"B103": "Слишком широкие права на файл",
	"B104": "Привязка к 0.0.0.0: сервис доступен на всех интерфейсах",
	"B105": "Пароль захардкожен в коде",
	"B106": "Пароль передан аргументом функции",
	"B107": "Пароль в значении по умолчанию",
	"B108": "Предсказуемый путь во временном каталоге",
	"B110": "Исключение проглочено (try/except/pass)",
	"B112": "Исключение проглочено (try/except/continue)",
	"B301": "Небезопасная десериализация pickle",
	"B311": "Слабый генератор случайных чисел (random)",
	"B324": "Слабый хеш (md5/sha1)",
	"B404": "Импортирован модуль subprocess: запуск внешних процессов",
	"B506": "Небезопасная загрузка YAML",
	"B602": "Запуск shell с параметром shell=True",
	"B603": "Запуск внешнего процесса без проверки входных данных",
	"B604": "Вызов функции с shell=True",
	"B605": "Запуск процесса через os.system",
	"B607": "Запуск процесса по неполному пути: может выполниться чужой бинарник",
	"B608": "SQL-запрос собран конкатенацией строк",
	"B609": "Запуск через wildcard в аргументах",
	"B610": "SQL через Django extra()",
	"B611": "SQL через Django RawSQL",
	"B701": "Автоэкранирование Jinja2 отключено",
	"B702": "Использование Mako-шаблонов без экранирования",
}

// analyzerNames — человеческие имена анализаторов: код bandit/B404 в
// основной таблице ничего не говорит читателю.
var analyzerNames = map[string]string{
	"bandit":       "Bandit · Python",
	"gosec":        "gosec · Go",
	"semgrep":      "Semgrep",
	"ast":          "SGATE AST · Go",
	"astpy":        "SGATE AST · Python",
	"taint":        "SGATE taint · Go",
	"ssa":          "SGATE SSA · Go",
	"authz":        "SGATE авторизация",
	"passive-wstg": "SGATE passive",
}

// AnalyzerName возвращает читаемое имя анализатора.
func AnalyzerName(analyzer string) string {
	if name, ok := analyzerNames[analyzer]; ok {
		return name
	}
	if analyzer == "" {
		return "—"
	}
	return analyzer
}

// Describe возвращает человеческое пояснение находки: сначала описание из
// GOST-каталога (gosec, semgrep, taint, ssa), затем словарь Bandit, затем
// честное «требует проверки».
func Describe(f sarif.Finding) string {
	if strings.TrimSpace(f.Description) != "" {
		return f.Description
	}
	if info, ok := gost.Lookup(f.Analyzer, f.RuleID); ok && strings.TrimSpace(info.Summary) != "" {
		return info.Summary
	}
	if s, ok := banditDescriptions[f.RuleID]; ok {
		return s
	}
	switch {
	case strings.HasPrefix(f.RuleID, "sgate-ast-identity"):
		return "Идентичность берётся из параметра запроса без проверки подписи"
	case strings.HasPrefix(f.RuleID, "sgate-ast-"):
		return "Правило AST-модуля SGATE: требует проверки"
	}
	return "Требует проверки: правило " + f.RuleID
}

// codeURL собирает ссылку на строку кода в GitHub, если репозиторий задан
// как org/name и известна ревизия. Иначе пустая строка: лучше показать
// путь текстом, чем вести в никуда.
func codeURL(repo, commit, file string, line int) string {
	repo = strings.TrimSpace(repo)
	commit = strings.TrimSpace(commit)
	if strings.Contains(repo, "://") || strings.HasPrefix(repo, "/") || strings.Count(repo, "/") != 1 {
		return ""
	}
	if len(commit) < 7 || len(commit) > 40 {
		return ""
	}
	for _, r := range commit {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return ""
		}
	}
	file = strings.TrimPrefix(filepath.ToSlash(file), "/")
	if file == "" || strings.Contains(file, "..") {
		return ""
	}
	url := "https://github.com/" + repo + "/blob/" + commit + "/" + file
	if line > 0 {
		url += "#L" + strconv.Itoa(line)
	}
	return url
}
