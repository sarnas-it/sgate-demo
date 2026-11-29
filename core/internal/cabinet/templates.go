package cabinet

// templates — серверный HTML без сборки фронтенда: для пилота достаточно
// списка запусков и карточки, а зависимостей меньше.
const templates = `
{{define "head"}}<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root{--bg:#0f172a;--card:#fff;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;--accent:#0e9f6e}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 -apple-system,Segoe UI,Roboto,Arial,sans-serif;background:#f1f5f9;color:var(--ink)}
header{background:var(--bg);color:#fff;padding:14px 24px;display:flex;align-items:center;gap:16px}
header a{color:#cbd5e1;text-decoration:none}
header .brand{font-weight:700;font-size:18px;color:#fff}
main{max-width:1100px;margin:24px auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:16px}
h1{font-size:20px;margin:0 0 10px}
h2{font-size:15px;margin:18px 0 8px;color:#334155}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
tr:hover td{background:#f8fafc}
a{color:#2563eb;text-decoration:none}
a:hover{text-decoration:underline}
.muted{color:var(--muted)}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}
.chip{padding:3px 9px;border-radius:999px;font-size:12px;font-weight:600}
.sev-crit{background:#fee2e2;color:#b91c1c}
.sev-high{background:#ffedd5;color:#c2410c}
.sev-med{background:#fef9c3;color:#a16207}
.sev-low{background:#dbeafe;color:#1d4ed8}
.sev-info{background:#e2e8f0;color:#475569}
code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;background:#f1f5f9;padding:1px 4px;border-radius:4px}
.empty{color:var(--muted);padding:24px;text-align:center}
.failed{color:#b91c1c;font-size:12px}
</style>
</head><body>
<header><span class="brand">SGATE</span><a href="/">запуски</a><span class="muted">кабинет пилота</span></header>
{{end}}

{{define "foot"}}</body></html>{{end}}

{{define "index"}}{{template "head" .}}
<main>
<div class="card">
<h1>Запуски</h1>
{{if .Runs}}
<table>
<thead><tr><th>Репозиторий</th><th>Когда</th><th>Находок</th><th>Критично</th><th>Высоких</th><th>Средних</th><th>Низких</th><th>Анализаторы</th></tr></thead>
<tbody>
{{range .Runs}}
<tr>
<td><a href="/runs/{{.ID}}">{{.Repo}}</a>{{if .Failed}}<div class="failed">сбой: {{range .Failed}}{{.}} {{end}}</div>{{end}}</td>
<td class="muted">{{date .Started}}<br><code>{{.ID}}</code></td>
<td><a href="/runs/{{.ID}}">{{.Total}}</a></td>
<td>{{.Critical}}</td><td>{{.High}}</td><td>{{.Medium}}</td><td>{{.Low}}</td>
<td class="muted">{{.Analyzers}}</td>
</tr>
{{end}}
</tbody></table>
{{else}}
<div class="empty">Запусков пока нет. Отправьте первый:<br>
<code>POST /api/v1/runs</code> с токеном проекта.</div>
{{end}}
</div>
</main>{{template "foot"}}{{end}}

{{define "run"}}{{template "head" .}}
<main>
<div class="card">
<h1>{{.Summary.Repo}}</h1>
<div class="muted">
запуск <code>{{.Run.Meta.ID}}</code>
{{if .Run.Meta.Commit}} · ревизия <code>{{short .Run.Meta.Commit 12}}</code>{{end}}
{{if .Run.Meta.Config}} · конфиг <code>{{.Run.Meta.Config}}</code>{{end}}
 · {{date .Run.Meta.Started}}
</div>
<div class="chips">
<span class="chip sev-crit">критично {{.Summary.Critical}}</span>
<span class="chip sev-high">высоких {{.Summary.High}}</span>
<span class="chip sev-med">средних {{.Summary.Medium}}</span>
<span class="chip sev-low">низких {{.Summary.Low}}</span>
<span class="chip sev-info">всего {{.Summary.Total}}</span>
</div>
{{if .Run.Meta.Failed}}<div class="failed">Сбойные анализаторы: {{range .Run.Meta.Failed}}{{.}} {{end}} — «находок нет» недостоверно.</div>{{end}}
{{if .Run.Meta.Analyzers}}<div class="muted">Анализаторы: {{range .Run.Meta.Analyzers}}<code>{{.}}</code> {{end}}</div>{{end}}
</div>

{{if .Findings}}
<div class="card">
<h2>Находки</h2>
<table>
<thead><tr><th>Уровень</th><th>Правило</th><th>Расположение</th><th>Что</th></tr></thead>
<tbody>
{{range .Findings}}
<tr>
<td><span class="chip {{sevClass .Severity}}">{{sevLabel .Severity}}</span></td>
<td><code>{{.Analyzer}}/{{.RuleID}}</code>{{if .GOSTType}}<div class="muted">ГОСТ {{.GOSTType}}</div>{{end}}</td>
<td><code>{{.File}}:{{.Line}}</code></td>
<td>{{.Message}}</td>
</tr>
{{end}}
</tbody></table>
</div>
{{else}}
<div class="card empty">Находок нет. Проверьте, что анализаторы действительно просканировали файлы (раздел «Анализаторы» выше).</div>
{{end}}

{{if .ByAnalyzer}}
<div class="card"><h2>По анализаторам</h2>
<table><tbody>{{range .ByAnalyzer}}<tr><td><code>{{.Name}}</code></td><td>{{.N}}</td></tr>{{end}}</tbody></table>
</div>
{{end}}
</main>{{template "foot"}}{{end}}
`
