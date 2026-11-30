package cabinet

// templates — серверный HTML без сборки фронтенда: для пилота достаточно
// списка запусков, проектов и пользователей.
const templates = `
{{define "head"}}<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root{--bg:#0f172a;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;--accent:#0e9f6e}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 -apple-system,Segoe UI,Roboto,Arial,sans-serif;background:#f1f5f9;color:var(--ink)}
header{background:var(--bg);color:#fff;padding:12px 24px;display:flex;align-items:center;gap:18px}
header a{color:#cbd5e1;text-decoration:none}
header a:hover{color:#fff}
header .brand{font-weight:700;font-size:18px;color:#fff}
header .spacer{flex:1}
header form{margin:0}
header button{background:transparent;border:1px solid #334155;color:#cbd5e1;border-radius:6px;padding:4px 10px;cursor:pointer}
main{max-width:1100px;margin:24px auto;padding:0 16px}
.card{background:#fff;border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:16px}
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
.legend{font-size:12.5px;color:var(--muted);margin:-4px 0 10px}
.explain{margin-top:5px;font-size:12px;color:#475569}
.explain .lbl{font-weight:600;color:#334155}
details.orig{margin-top:4px;font-size:12px}
details.orig summary{cursor:pointer;color:var(--muted)}
.ev{margin-top:4px;padding:8px 10px;background:#f8fafc;border:1px solid var(--line);border-radius:6px}
.ev .lbl{font-weight:600;color:#334155}
.std{margin-top:3px;font-size:11.5px}
details.howto{margin-top:5px;font-size:12px}
details.howto summary{cursor:pointer;color:#2563eb}
details.howto pre{margin:6px 0 2px;padding:8px;background:#f8fafc;border:1px solid var(--line);border-radius:6px;font:11.5px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word}
.curl{margin-top:8px}
.curl textarea{width:100%;margin:4px 0 2px;padding:8px;border:1px solid #cbd5e1;border-radius:6px;background:#fff;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;resize:vertical;min-width:0}
.ev pre{margin:6px 0 2px;padding:8px;background:#0f172a;color:#e2e8f0;border-radius:6px;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word;max-height:220px;overflow:auto}
form.stack{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin:10px 0}
label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--muted)}
input,select{padding:7px 9px;border:1px solid #cbd5e1;border-radius:7px;font:inherit;min-width:180px}
button.primary{background:var(--accent);color:#fff;border:0;border-radius:7px;padding:8px 14px;font:inherit;cursor:pointer}
.token{background:#ecfdf5;border:1px solid #a7f3d0;border-radius:8px;padding:10px 12px;margin:10px 0}
.msg{background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;padding:8px 12px;margin:10px 0;font-size:13px}
.login{max-width:400px;margin:64px auto;padding:26px}
.login .brand{font-weight:700;font-size:22px;color:var(--bg);text-align:center;margin-bottom:6px}
.login h1{text-align:center;margin-bottom:18px}
.login form{display:flex;flex-direction:column;gap:14px;margin:0;align-items:stretch}
.login label{font-size:13px}
.login input{width:100%;min-width:0}
.login button{width:100%}
.checkboxes{display:flex;gap:12px;flex-wrap:wrap}
.checkboxes label{flex-direction:row;align-items:center;gap:6px;color:var(--ink);font-size:13px}
</style>
</head><body>
{{if .User}}<header>
<span class="brand">SGATE</span>
<a href="{{url "/"}}">запуски</a>
{{if .IsAdmin}}<a href="{{url "/projects"}}">проекты</a><a href="{{url "/admin/users"}}">пользователи</a><a href="{{url "/admin/billing"}}">оплата</a><a href="{{url "/admin/audit"}}">журнал</a>{{end}}
<span class="spacer"></span>
<a href="{{url "/account"}}">{{.User.Email}}</a>
<form method="post" action="{{url "/logout"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">выход</button></form>
</header>{{end}}
{{end}}

{{define "foot"}}</body></html>{{end}}

{{define "login"}}{{template "head" .}}
<main><div class="card login">
<div class="brand">SGATE</div>
<h1>Вход в кабинет</h1>
{{if .Error}}<div class="failed">{{if .Message}}{{.Message}}{{else}}Неверный email или пароль.{{end}}</div>{{end}}
{{if .Reset}}<div class="msg">Пароль изменён. Войдите с новым паролем.</div>{{end}}
<form method="post" action="{{url "/login"}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Email<input name="email" type="email" required autofocus></label>
<label>Пароль<input name="password" type="password" required></label>
<button class="primary" type="submit">Войти</button>
</form>
<div class="muted" style="margin-top:12px;font-size:12px">Забыли пароль? Администратор выпустит одноразовую ссылку для сброса.</div>
</div></main>{{template "foot"}}{{end}}

{{define "index"}}{{template "head" .}}
<main>
<div class="card">
<h1>Запуски</h1>
<form method="get" action="{{url "/"}}" class="stack">
<label>Проект
<select name="project">
<option value="">все проекты</option>
{{range .Projects}}<option value="{{.ID}}" {{if eq $.SelectedProject .ID}}selected{{end}}>{{.Name}}</option>{{end}}
</select>
</label>
<label>История
<select name="per">
{{range .PerOptions}}<option value="{{.}}" {{if eq $.Per .}}selected{{end}}>последние {{.}} на проект</option>{{end}}
</select>
</label>
<button class="primary" type="submit">Показать</button>
{{if .SelectedProject}}<a href="{{url "/"}}?per={{.Per}}">сбросить проект</a>{{end}}
</form>
<div class="legend">Показаны последние {{.Per}} запуска каждого проекта. Полная история — на странице проекта.</div>
{{if .Runs}}
<table>
<thead><tr><th>Проект</th><th>Репозиторий</th><th>Когда</th><th>Находок</th><th>Критично</th><th>Высоких</th><th>Средних</th><th>Низких</th></tr></thead>
<tbody>
{{range .Runs}}
<tr>
<td>{{if .ProjectID}}<a href="{{url "/projects/"}}{{.ProjectID}}">{{.Project}}</a>{{else if .Project}}{{.Project}}{{else}}<span class="muted">—</span>{{end}}</td>
<td><code>{{.Repo}}</code>{{if .Failed}}<div class="failed">сбой: {{range .Failed}}{{.}} {{end}}</div>{{end}}</td>
<td class="muted">{{date .Started}}<br><code>{{.ID}}</code></td>
<td>{{.Total}}</td>
<td>{{.Critical}}</td><td>{{.High}}</td><td>{{.Medium}}</td><td>{{.Low}}</td>
</tr>
{{end}}
</tbody></table>
{{else}}
<div class="empty">Запусков пока нет. Отправьте первый:<br>
<code>POST /api/v1/runs</code> с токеном проекта.</div>
{{end}}
</div>

{{if .SCA}}
<div class="card">
<h2>Уязвимые зависимости</h2>
<div class="legend">Результаты SCA (Deps) по последнему отчёту каждого проекта.</div>
<table>
<thead><tr><th>Проект</th><th>Проверено пакетов</th><th>Уязвимых</th><th>Критично</th><th>Высоких</th><th>Обновлён</th><th></th></tr></thead>
<tbody>
{{range .SCA}}
<tr>
<td>{{.Project}}</td>
<td>{{.Checked}}</td>
<td>{{.Packages}}</td>
<td>{{if .Critical}}<span class="chip sev-crit">{{.Critical}}</span>{{else}}0{{end}}</td>
<td>{{if .High}}<span class="chip sev-high">{{.High}}</span>{{else}}0{{end}}</td>
<td class="muted">{{date .Updated}}</td>
<td><a href="{{url "/sca/"}}{{.ProjectID}}">подробно</a></td>
</tr>
{{end}}
</tbody></table>
</div>
{{end}}
</main>{{template "foot"}}{{end}}

{{define "run"}}{{template "head" .}}
<main>
<div class="card">
<h1>{{.Project.Name}}</h1>
<div class="muted" style="margin:-4px 0 6px">{{.Repo}} · <a href="{{url "/projects/"}}{{.Project.ID}}">страница проекта</a></div>
<div class="legend">Скачать отчёт:
<a href="{{url "/runs/"}}{{.Run.Meta.ID}}/report.pdf">PDF</a> ·
<a href="{{url "/runs/"}}{{.Run.Meta.ID}}/report.md">Markdown</a> ·
<a href="{{url "/runs/"}}{{.Run.Meta.ID}}/report.sarif">SARIF</a>
</div>
<div class="legend">Результаты проверки репозитория. «Уровень» — насколько опасно; «Проблема» — что нашёл анализатор; «Где» — место в коде; «Источник» — чем найдено.</div>
<div class="muted">
запуск <code>{{.Run.Meta.ID}}</code>
{{if .Run.Meta.Commit}} · ревизия <code>{{short .Run.Meta.Commit 12}}</code>{{else}} · <span class="failed">ревизия не записана: ссылки на код недоступны</span>{{end}}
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
{{if .Run.Meta.Analyzers}}<div class="muted">Проверяли: {{range .Run.Meta.Analyzers}}<span title="{{analyzerAbout .}}">{{analyzerName .}}</span> · {{end}}{{if .Run.Meta.Failed}}<span class="failed">сбой: {{range .Run.Meta.Failed}}{{analyzerName .}} {{end}}</span>{{end}}</div>{{end}}
</div>

{{if .Findings}}
<div class="card">
<h2>Находки</h2>
<table>
<thead><tr><th>Уровень</th><th>Проблема</th><th>Где</th><th>Источник</th></tr></thead>
<tbody>
{{range .Findings}}
<tr>
<td><span class="chip {{sevClass .Severity}}">{{sevLabel .Severity}}</span></td>
<td>{{describe .}}
<div class="explain"><span class="lbl">Почему:</span> {{why .}}</div>
<div class="explain"><span class="lbl">Что делать:</span> {{fix .}}</div>
{{if or .Message .RuleID}}<details class="orig"><summary>детали</summary>
{{if .RuleID}}<div class="muted">Правило: {{.Analyzer}}/{{.RuleID}}</div>{{end}}
{{if .Message}}<div class="muted">{{.Message}}</div>{{end}}
</details>{{end}}</td>
{{$url := codeURL $.Run.Meta.Repo $.Run.Meta.Commit .File .Line}}
<td>{{if $url}}<a href="{{$url}}" target="_blank" rel="noopener" title="{{.File}}:{{.Line}}">{{base .File}}:{{.Line}}</a>{{else}}<code title="{{.File}}:{{.Line}}">{{base .File}}:{{.Line}}</code>{{end}}</td>
<td>{{analyzerName .Analyzer}}{{if .GOSTType}}<div class="muted">ГОСТ {{.GOSTType}}</div>{{end}}</td>
</tr>
{{end}}
</tbody></table>
</div>
{{else}}
<div class="card empty">Находок нет. Проверьте строку «Проверяли» выше: возможно, часть анализаторов не запускалась.</div>
{{end}}

{{if .HasSCA}}
<div class="card">
<h2>Уязвимые зависимости</h2>
<div class="legend">SCA (Deps), последний отчёт проекта от {{date .SCA.Updated}}, проверено пакетов: {{.SCAStats.Checked}}.</div>
<div class="chips">
<span class="chip sev-crit">критично {{.SCAStats.Critical}}</span>
<span class="chip sev-high">высоких {{.SCAStats.High}}</span>
<span class="chip sev-med">средних {{.SCAStats.Medium}}</span>
<span class="chip sev-low">низких {{.SCAStats.Low}}</span>
</div>
{{if .SCARows}}
<table>
<thead><tr><th>Уровень</th><th>Пакет</th><th>Advisory</th><th>Что</th><th>Исправлено в</th></tr></thead>
<tbody>
{{range .SCARows}}
<tr>
<td><span class="chip {{sevClass .Severity}}">{{sevLabel .Severity}}</span></td>
<td><code>{{.Package}}</code> {{.Version}}</td>
<td><code>{{.Advisory}}</code></td>
<td>{{.Summary}}</td>
<td class="muted">{{if .Fixed}}{{.Fixed}}{{else}}—{{end}}</td>
</tr>
{{end}}
</tbody></table>
{{else}}<div class="empty">Уязвимых зависимостей в последнем отчёте нет.</div>{{end}}
<p><a href="{{url "/sca/"}}{{.Project.ID}}">все зависимости проекта</a></p>
</div>
{{else}}
<div class="card empty">SCA-отчёт для проекта ещё не загружен.</div>
{{end}}

{{if .OtherRuns}}
<div class="card">
<h2>Другие запуски проекта</h2>
<table>
<thead><tr><th>Когда</th><th>Запуск</th><th>Находок</th><th>Высоких</th></tr></thead>
<tbody>
{{range .OtherRuns}}
<tr><td class="muted">{{date .Started}}</td><td><a href="{{url "/runs/"}}{{.ID}}"><code>{{.ID}}</code></a></td><td>{{.Total}}</td><td>{{.High}}</td></tr>
{{end}}
</tbody></table>
</div>
{{end}}
</main>{{template "foot"}}{{end}}

{{define "projects"}}{{template "head" .}}
<main>
<div class="card">
<h1>Проекты</h1>
{{if .Message}}<div class="msg">{{.Message}}</div>{{end}}
{{if .NewToken}}<div class="token">Токен приёма запусков (показывается один раз):<br><code>{{.NewToken}}</code></div>{{end}}
<form method="post" action="{{url "/projects"}}" class="stack">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Название<input name="name" required placeholder="sgate-demo"></label>
<label>Репозиторий<input name="repo" required placeholder="sarnas-it/sgate-demo"></label>
<button class="primary" type="submit">Создать проект</button>
</form>
<table>
<thead><tr><th>Название</th><th>Репозиторий</th><th>Создан</th><th>Токен</th></tr></thead>
<tbody>
{{range .Projects}}
<tr><td>{{.Name}}</td><td><code>{{.Repo}}</code></td><td class="muted">{{date .CreatedAt}}</td>
<td><form method="post" action="{{url "/projects/"}}{{.ID}}/rotate"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button type="submit">выпустить новый</button></form></td></tr>
{{end}}
</tbody></table>
</div>
</main>{{template "foot"}}{{end}}

{{define "users"}}{{template "head" .}}
<main>
<div class="card">
<h1>Пользователи</h1>
{{if .Message}}<div class="msg">{{.Message}}</div>{{end}}
<form method="post" action="{{url "/admin/users"}}" class="stack">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Email<input name="email" type="email" required></label>
<label>Пароль<input name="password" type="password" required minlength="12" placeholder="мин. 12 символов"></label>
<label>Роль<select name="role"><option value="viewer">viewer</option><option value="admin">admin</option></select></label>
<div class="checkboxes">{{range .Projects}}<label><input type="checkbox" name="projects" value="{{.ID}}">{{.Name}}</label>{{end}}</div>
<button class="primary" type="submit">Создать</button>
</form>
<table>
<thead><tr><th>Email</th><th>Роль</th><th>Проекты</th><th>Доступ</th><th></th></tr></thead>
<tbody>
{{range .Users}}
<tr><td>{{.Email}}</td><td>{{.Role}}</td><td class="muted">{{len .Projects}}</td>
<td>{{if .Disabled}}<span class="chip sev-crit">выключен</span>{{else}}<span class="chip sev-low">активен</span>{{end}}</td>
<td><a href="{{url "/admin/users/"}}{{.ID}}">проекты</a>
<form method="post" action="{{url "/admin/users/"}}{{.ID}}/status" style="display:inline">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="status" value="{{if .Disabled}}enable{{else}}disable{{end}}">
<button type="submit">{{if .Disabled}}включить{{else}}выключить{{end}}</button>
</form></td></tr>
{{end}}
</tbody></table>
</div>
</main>{{template "foot"}}{{end}}

{{define "user"}}{{template "head" .}}
<main>
<div class="card">
<h1>Проекты: {{.Target.Email}}</h1>
{{if .ResetLink}}<div class="token">Ссылка для сброса пароля (одноразовая, до {{.ResetExpires}}):<br><code>{{.ResetLink}}</code></div>{{end}}
<form method="post" action="{{url "/admin/users/"}}{{.Target.ID}}/reset" style="margin-bottom:12px">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">Выпустить ссылку сброса пароля</button>
</form>
<form method="post" action="{{url "/admin/users/"}}{{.Target.ID}}/projects">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="checkboxes">{{range .Projects}}<label><input type="checkbox" name="projects" value="{{.ID}}" {{if hasProject $.Target.Projects .ID}}checked{{end}}>{{.Name}}</label>{{end}}</div>
<p><button class="primary" type="submit">Сохранить</button> <a href="{{url "/admin/users"}}">назад</a></p>
</form>
</div>
</main>{{template "foot"}}{{end}}

{{define "sca"}}{{template "head" .}}
<main>
<div class="card">
<h1>{{.Project.Name}} · зависимости</h1>
<div class="legend">Уязвимые пакеты по последнему отчёту Deps. «Fixed» — версии, где уязвимость исправлена.</div>
<div class="chips">
<span class="chip sev-crit">критично {{.Stats.Critical}}</span>
<span class="chip sev-high">высоких {{.Stats.High}}</span>
<span class="chip sev-med">средних {{.Stats.Medium}}</span>
<span class="chip sev-low">низких {{.Stats.Low}}</span>
<span class="chip sev-info">проверено пакетов {{.Stats.Checked}}</span>
</div>
{{if .Rows}}
<table>
<thead><tr><th>Уровень</th><th>Пакет</th><th>Advisory</th><th>Что</th><th>Исправлено в</th></tr></thead>
<tbody>
{{range .Rows}}
<tr>
<td><span class="chip {{sevClass .Severity}}">{{sevLabel .Severity}}</span></td>
<td><code>{{.Package}}</code> {{.Version}}</td>
<td><code>{{.Advisory}}</code></td>
<td>{{.Summary}}</td>
<td class="muted">{{if .Fixed}}{{.Fixed}}{{else}}—{{end}}</td>
</tr>
{{end}}
</tbody></table>
{{else}}
<div class="empty">Уязвимых зависимостей в последнем отчёте нет.</div>
{{end}}
</div>
</main>{{template "foot"}}{{end}}
{{define "project"}}{{template "head" .}}
<main>
<div class="card">
<h1>{{.Project.Name}}</h1>
<div class="legend">Репозиторий <code>{{.Project.Repo}}</code> · создан {{date .Project.CreatedAt}} · <a href="{{url "/projects/"}}{{.Project.ID}}/report.pdf">скачать отчёт (PDF)</a> · <a href="{{url "/projects/"}}{{.Project.ID}}/connect">как подключить CI</a></div>
<div class="chips">
<span class="chip sev-info">тариф {{.Plan.Name}}{{if .Plan.PriceMonth}} · {{.Plan.PriceMonth}} ₽/мес{{else}} · бесплатно{{end}}</span>
{{if .Plan.PriceMonth}}<span class="chip {{if .PlanActive}}sev-low{{else}}sev-crit{{end}}">{{if .PlanActive}}оплачен ещё {{.DaysLeft}} дн.{{else}}оплата истекла — загрузка закрыта{{end}}</span>{{end}}
<span class="chip sev-info">{{.Plan.RunsPerDay}} запусков/сутки · хранение {{.Plan.RetDays}} дн./{{.Plan.RetRuns}}</span>
</div>
</div>

<div class="card">
<h2>Проверки (SAST)</h2>
{{if .Runs}}
<table>
<thead><tr><th>Когда</th><th>Запуск</th><th>Находок</th><th>Высоких</th><th>Сбойные</th></tr></thead>
<tbody>
{{range .Runs}}
<tr>
<td class="muted">{{date .Started}}</td>
<td><a href="{{url "/runs/"}}{{.ID}}"><code>{{.ID}}</code></a></td>
<td>{{.Total}}</td><td>{{.High}}</td>
<td class="muted">{{if .Failed}}{{range .Failed}}{{.}} {{end}}{{else}}—{{end}}</td>
</tr>
{{end}}
</tbody></table>
{{else}}<div class="empty">Запусков ещё нет.</div>{{end}}
</div>

{{if .Latest}}
<div class="card">
<h2>Последние находки ({{.Latest.Meta.ID}})</h2>
<div class="legend">Показаны до 20 находок последнего запуска.</div>
<table>
<thead><tr><th>Уровень</th><th>Проблема</th><th>Где</th><th>Источник</th></tr></thead>
<tbody>
{{range .LatestFindings}}
{{$url := codeURL $.Latest.Meta.Repo $.Latest.Meta.Commit .File .Line}}
<tr>
<td><span class="chip {{sevClass .Severity}}">{{sevLabel .Severity}}</span></td>
<td>{{describe .}}</td>
<td>{{if $url}}<a href="{{$url}}" target="_blank" rel="noopener">{{base .File}}:{{.Line}}</a>{{else}}<code>{{base .File}}:{{.Line}}</code>{{end}}</td>
<td>{{analyzerName .Analyzer}}</td>
</tr>
{{end}}
</tbody></table>
{{if .LatestMore}}<p><a href="{{url "/runs/"}}{{.Latest.Meta.ID}}">все находки запуска</a></p>{{end}}
</div>
{{end}}

<div class="card">
<h2>Уязвимые зависимости</h2>
{{if .HasSCA}}
<div class="legend">SCA (Deps), последний отчёт от {{date .SCA.Updated}}, проверено пакетов: {{.SCAStats.Checked}}.</div>
<div class="chips">
<span class="chip sev-crit">критично {{.SCAStats.Critical}}</span>
<span class="chip sev-high">высоких {{.SCAStats.High}}</span>
<span class="chip sev-med">средних {{.SCAStats.Medium}}</span>
<span class="chip sev-low">низких {{.SCAStats.Low}}</span>
</div>
{{if .SCARows}}
<table>
<thead><tr><th>Уровень</th><th>Пакет</th><th>Advisory</th><th>Что</th><th>Исправлено в</th></tr></thead>
<tbody>
{{range .SCARows}}
<tr>
<td><span class="chip {{sevClass .Severity}}">{{sevLabel .Severity}}</span></td>
<td><code>{{.Package}}</code> {{.Version}}</td>
<td><code>{{.Advisory}}</code></td>
<td>{{.Summary}}</td>
<td class="muted">{{if .Fixed}}{{.Fixed}}{{else}}—{{end}}</td>
</tr>
{{end}}
</tbody></table>
{{else}}<div class="empty">Уязвимых зависимостей нет.</div>{{end}}
<p><a href="{{url "/sca/"}}{{.Project.ID}}">отдельная страница зависимостей</a></p>
{{else}}<div class="empty">SCA-отчёт не загружен.</div>{{end}}
</div>

<div class="card">
<h2>DAST</h2>
{{if .HasDAST}}
<div class="legend">Последний отчёт от {{date .DASTStats.Updated}}. Сканеры: {{range .DASTStats.Scanners}}<code>{{.}}</code> {{end}}</div>
{{if .DAST.ScannerUpdated}}<div class="muted">Свежесть по сканерам: {{range $k, $v := .DAST.ScannerUpdated}}{{analyzerName $k}} — {{date $v}}; {{end}}результаты обновляются по сканерам и не затирают друг друга.</div>{{end}}
<div class="chips">
<span class="chip {{if .DASTStats.ATHZ}}sev-low{{else}}sev-med{{end}}">ATHZ: {{if .DASTStats.ATHZ}}проверено{{else}}не проверено{{end}}</span>
<span class="chip sev-crit">критично {{.DASTStats.Critical}}</span>
<span class="chip sev-high">высоких {{.DASTStats.High}}</span>
<span class="chip sev-med">средних {{.DASTStats.Medium}}</span>
<span class="chip sev-low">низких {{.DASTStats.Low}}</span>
</div>
<div class="legend">Для каждой находки раскрывается «запрос и ответ»: что отправлено и что вернул сервер. Токены в заголовках скрыты.</div>
{{if .DAST.Findings}}
<table>
<thead><tr><th>Уровень</th><th>Проблема</th><th>Запрос</th><th>Источник</th></tr></thead>
<tbody>
{{range .DAST.Findings}}
<tr>
<td><span class="chip {{sevClass .Severity}}">{{sevLabel .Severity}}</span></td>
<td>{{.Message}}
{{with refs .}}<div class="muted std">Стандарты: {{.}}</div>{{end}}
{{with .Evidence}}<details class="orig"><summary>запрос и ответ</summary>
<div class="ev">
<div><span class="lbl">отправлено:</span> <code>{{.Method}} {{.URL}}</code></div>
{{range $k, $v := .RequestHeaders}}<div class="muted">{{$k}}: {{$v}}</div>{{end}}
{{if .RequestBody}}<pre>{{.RequestBody}}</pre>{{end}}
<div><span class="lbl">получено:</span> <code>{{.Status}}</code></div>
{{range $k, $v := .ResponseHeaders}}<div class="muted">{{$k}}: {{$v}}</div>{{end}}
{{if .ResponseBody}}<pre>{{.ResponseBody}}</pre>{{end}}
{{$cmd := curl .}}{{if $cmd}}<div class="curl"><span class="lbl">проверить curl:</span>
<textarea readonly rows="3" onclick="this.select()">{{$cmd}}</textarea>
<div class="muted">${ИМЯ} — переменная с токеном роли, подставьте свой.</div></div>{{end}}
</div>
</details>{{end}}</td>
<td>{{with .Evidence}}<code>{{endpoint .}}</code>{{else}}<code>{{base .File}}:{{.Line}}</code>{{end}}</td>
<td>{{analyzerName .Analyzer}}</td>
</tr>
{{end}}
</tbody></table>
{{else}}<div class="empty">Отклонений DAST нет.</div>{{end}}
{{else}}<div class="empty">DAST-отчёт не загружен.</div>{{end}}
</div>

{{if .WGTCoverage}}
<div class="card">
<h2>Покрытие OWASP WSTG</h2>
<div class="legend">Чек-лист пентестера: что проверено автоматически, где есть находки и что осталось руками. <a href="{{url "/projects/"}}{{.Project.ID}}/checklist.md">скачать чек-лист (.md)</a></div>
<table>
<thead><tr><th>Пункт WSTG</th><th>Статус</th><th>Ограничение</th></tr></thead>
<tbody>
{{range .WGTCoverage}}
<tr>
<td>{{.ID}} — {{.Title}}
{{if .Command}}<details class="howto"><summary>как запустить</summary>
<pre>{{.Command}}</pre>
<div class="muted">Команда для инженера SGATE: кабинет не сканирует адреса сам. Нужны <code>CABINET_URL</code> и <code>CABINET_TOKEN</code> проекта. Загрузка обновит только этот сканер — остальные останутся как были.</div>
</details>{{end}}
{{if .Manual}}<div class="muted">автоматической проверки нет — только вручную</div>{{end}}
</td>
<td><span class="chip {{statusClass .Status}}">{{.Status}}</span></td>
<td class="muted">{{.Reason}}</td>
</tr>
{{end}}
</tbody></table>
</div>
{{end}}
</main>{{template "foot"}}{{end}}

{{define "account"}}{{template "head" .}}
<main>
<div class="card">
<h1>Аккаунт</h1>
<div class="legend">{{.User.Email}}{{- if .User.Role}} · роль {{.User.Role}}{{end}}</div>
{{if .Message}}<div class="msg">{{.Message}}</div>{{end}}
{{if .Error}}<div class="failed">{{.Error}}</div>{{end}}
<h2>Смена пароля</h2>
<form method="post" action="{{url "/account/password"}}" class="stack">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Текущий пароль<input name="current" type="password" required autocomplete="current-password"></label>
<label>Новый пароль<input name="new" type="password" required minlength="{{.MinLen}}" autocomplete="new-password" placeholder="мин. {{.MinLen}} символов"></label>
<label>Повторите<input name="confirm" type="password" required minlength="{{.MinLen}}" autocomplete="new-password"></label>
<button class="primary" type="submit">Изменить пароль</button>
</form>
<div class="legend">После смены остальные сеансы этого пользователя завершаются.</div>

<h2>Согласие на обработку персональных данных</h2>
{{if .User.ConsentVersion}}
<div class="muted">Принято {{date .User.ConsentAt}} · версия {{.User.ConsentVersion}}</div>
{{else}}
<div class="failed">Не принято — доступ к кабинету закрыт до согласия.</div>
{{end}}

<h2>Двухфакторная аутентификация</h2>
{{if .TOTPEnabled}}
<div class="msg">2FA включена: при входе нужен код из приложения.</div>
<form method="post" action="{{url "/account/2fa/disable"}}" class="stack">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Пароль<input name="password" type="password" required autocomplete="current-password"></label>
<label>Или recovery-код<input name="code" required autocomplete="one-time-code" placeholder="6 цифр или код восстановления"></label>
<button type="submit">Выключить 2FA</button>
</form>
{{else}}
<form method="post" action="{{url "/account/2fa/start"}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button class="primary" type="submit">Включить 2FA</button>
</form>
<div class="legend">Нужно приложение-аутентификатор: Google Authenticator, Aegis, 1Password, Bitwarden.</div>
{{end}}
</div>
</main>{{template "foot"}}{{end}}

{{define "audit"}}{{template "head" .}}
<main>
<div class="card">
<h1>Журнал действий</h1>
<div class="legend">Последние 200 записей из <code>{{.Path}}</code>: вход, выход, проекты, токены, пользователи, пароли.</div>
{{if .Entries}}
<table>
<thead><tr><th>Когда</th><th>Кто</th><th>Адрес</th><th>Действие</th><th>Объект</th><th>Результат</th></tr></thead>
<tbody>
{{range .Entries}}
<tr>
<td class="muted">{{date .Time}}</td>
<td>{{if .Actor}}{{.Actor}}{{else}}<span class="muted">—</span>{{end}}</td>
<td class="muted">{{.IP}}</td>
<td><code>{{.Action}}</code></td>
<td class="muted">{{if .Target}}{{.Target}}{{else}}—{{end}}</td>
<td class="muted">{{if .Result}}{{.Result}}{{else}}—{{end}}</td>
</tr>
{{end}}
</tbody></table>
{{else}}<div class="empty">Записей пока нет.</div>{{end}}
</div>
</main>{{template "foot"}}{{end}}

{{define "reset"}}{{template "head" .}}
<main><div class="card login">
<div class="brand">SGATE</div>
<h1>Новый пароль</h1>
{{if .Error}}<div class="failed">{{.Error}}</div>{{end}}
{{if not .Error}}
<form method="post" action="{{url "/reset/"}}{{.Token}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Новый пароль<input name="new" type="password" required minlength="12" autocomplete="new-password" placeholder="мин. 12 символов"></label>
<label>Повторите<input name="confirm" type="password" required minlength="12" autocomplete="new-password"></label>
<button class="primary" type="submit">Сохранить пароль</button>
</form>
{{end}}
</div></main>{{template "foot"}}{{end}}

{{define "connect"}}{{template "head" .}}
<main>
<div class="card">
<h1>{{.Project.Name}} · подключение</h1>
<div class="legend">Репозиторий <code>{{.Project.Repo}}</code>. Как отправлять результаты проверок в кабинет: токен показывается один раз при выпуске — сохраните его в секреты CI.</div>
{{if .IsAdmin}}
<form method="post" action="{{url "/projects/"}}{{.Project.ID}}/rotate" style="margin:8px 0">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">Выпустить токен (старый перестанет работать)</button>
</form>
{{else}}
<div class="muted">Токен проекта выдаёт администратор кабинета.</div>
{{end}}
</div>

<div class="card">
<h2>1. Переменные окружения</h2>
<pre>CABINET_URL={{.CabinetURL}}
CABINET_TOKEN=&lt;токен проекта&gt;</pre>
<div class="muted">В GitHub: Settings → Secrets and variables → Actions →
<code>SGATE_CABINET_URL</code> и <code>SGATE_CABINET_TOKEN</code>.</div>
</div>

<div class="card">
<h2>2. SAST: запуск и загрузка</h2>
<pre>- name: SGATE SAST
  env:
    CABINET_URL: {{ "${{ secrets.SGATE_CABINET_URL }}" }}
    CABINET_TOKEN: {{ "${{ secrets.SGATE_CABINET_TOKEN }}" }}
  run: |
    sgate -repo . -config analyzers.yaml -format sarif --record runs
    scripts/cabinet-upload.sh run runs</pre>
<div class="muted">Запуск появится на странице проекта: находки, ссылки на код, отчёт PDF.</div>
</div>

<div class="card">
<h2>3. Зависимости (SCA)</h2>
<pre>- name: SGATE SCA
  env:
    CABINET_URL: {{ "${{ secrets.SGATE_CABINET_URL }}" }}
    CABINET_TOKEN: {{ "${{ secrets.SGATE_CABINET_TOKEN }}" }}
  run: |
    deps scan --repo . --json sca.json
    scripts/cabinet-upload.sh sca sca.json</pre>
</div>

<div class="card">
<h2>4. DAST (по согласованному стенду)</h2>
<pre>- name: SGATE DAST
  env:
    CABINET_URL: {{ "${{ secrets.SGATE_CABINET_URL }}" }}
    CABINET_TOKEN: {{ "${{ secrets.SGATE_CABINET_TOKEN }}" }}
  run: |
    DAST_CONFIRM=1 sgatedast anon -config dast/anon.yaml -cabinet-out dast.json
    scripts/cabinet-upload.sh dast dast.json</pre>
<div class="muted">DAST запускается только по стенду, который согласован; кабинет сам адреса не сканирует.</div>
</div>

<div class="card">
<h2>5. Проверка</h2>
<div class="legend">После первого прогона на <a href="{{url "/projects/"}}{{.Project.ID}}">странице проекта</a> появятся запуск, зависимости и покрытие WSTG. Если запуск не появился — проверьте, что токен не перевыпущен и переменные заданы.</div>
</div>
</main>{{template "foot"}}{{end}}

{{define "login2fa"}}{{template "head" .}}
<main><div class="card login">
<div class="brand">SGATE</div>
<h1>Второй фактор</h1>
<div class="legend">Введите 6-значный код из приложения или recovery-код.</div>
{{if .Error}}<div class="failed">{{.Error}}</div>{{end}}
<form method="post" action="{{url "/login/2fa"}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Код<input name="code" required autofocus autocomplete="one-time-code" inputmode="numeric"></label>
<button class="primary" type="submit">Подтвердить</button>
</form>
</div></main>{{template "foot"}}{{end}}

{{define "2fa_setup"}}{{template "head" .}}
<main>
<div class="card">
<h1>Включение 2FA</h1>
{{if .Error}}<div class="failed">{{.Error}}</div>{{end}}
<div class="legend">1. Добавьте ключ в приложение-аутентификатор. 2. Введите код, который оно покажет.</div>
<h2>Ключ</h2>
<pre>{{.Secret}}</pre>
<h2>Ссылка для приложения</h2>
<pre>{{.URI}}</pre>
<form method="post" action="{{url "/account/2fa/enable"}}" class="stack">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Код из приложения<input name="code" required autocomplete="one-time-code" inputmode="numeric" placeholder="6 цифр"></label>
<button class="primary" type="submit">Включить</button>
</form>
<div class="legend">Пока код не подтверждён, 2FA не включена — можно уйти и вернуться.</div>
</div>
</main>{{template "foot"}}{{end}}

{{define "2fa_recovery"}}{{template "head" .}}
<main>
<div class="card">
<h1>2FA включена</h1>
<div class="msg">Сохраните recovery-коды: каждый работает один раз. Больше они не покажутся.</div>
<pre>{{range .Codes}}{{.}}
{{end}}</pre>
<div class="legend">Если потеряете телефон — входите recovery-кодом и выключайте 2FA в аккаунте.</div>
<p><a href="{{url "/account"}}">вернуться в аккаунт</a></p>
</div>
</main>{{template "foot"}}{{end}}

{{define "consent"}}{{template "head" .}}
<main><div class="card">
<h1>Согласие на обработку персональных данных</h1>
<div class="legend">Версия документа: {{.Version}}. Отдельное согласие — требование 152-ФЗ (с 01.09.2025, 156-ФЗ).</div>
{{if .Error}}<div class="failed">{{.Error}}</div>{{end}}

<h2>Кто обрабатывает</h2>
<p>Оператор сервиса SGATE (реквизиты — в публичной оферте). Контакт по вопросам
ПДн: <a href="mailto:privacy@sarnas.ru">privacy@sarnas.ru</a>.</p>

<h2>Зачем</h2>
<ul>
<li>регистрация и доступ к кабинету, аутентификация и двухфакторная защита;</li>
<li>поддержка и рассмотрение обращений;</li>
<li>безопасность сервиса и разбор инцидентов;</li>
<li>исполнение договора.</li>
</ul>

<h2>Какие данные</h2>
<p>Email, имя (если указано), организация и должность, телефон, IP-адрес,
сведения о сессиях и действиях в кабинете, хеш пароля, секрет TOTP и хеши
recovery-кодов, тексты обращений.</p>

<h2>Что делаем с данными</h2>
<p>Сбор, запись, хранение, уточнение, использование, передача субобработчикам
(хостинг, мониторинг), блокирование и удаление. Трансграничная передача не
осуществляется, базы данных — в РФ.</p>

<h2>Срок и отзыв</h2>
<p>До достижения целей, но не дольше срока договора и 30 дней после него;
журналы — 12 месяцев. Согласие можно отозвать письмом на
<a href="mailto:privacy@sarnas.ru">privacy@sarnas.ru</a> — обработка
прекратится, доступ к аккаунту будет закрыт.</p>

<h2>Права</h2>
<p>Доступ, исправление, удаление, ограничение обработки, отзыв согласия,
жалоба в Роскомнадзор. Ответ на обращение — 10 рабочих дней.</p>

<p>Полные документы: <a href="/legal/offer">оферта</a>,
<a href="/legal/privacy">политика обработки данных</a>,
<a href="/legal/consent">полный текст согласия</a>,
<a href="/legal/sla">SLA</a>.</p>

<form method="post" action="{{url "/consent"}}" class="stack" style="margin-top:16px">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label class="checkboxes" style="flex-direction:row;align-items:center">
<input type="checkbox" name="agree" required style="min-width:0">
<span>Я ознакомлен(а) с условиями и даю согласие на обработку персональных данных.</span>
</label>
<button class="primary" type="submit">Принять и продолжить</button>
</form>
<div class="legend">Фиксируются версия документа, дата, время и IP — чтобы согласие можно было подтвердить.</div>
</div></main>{{template "foot"}}{{end}}

{{define "billing"}}{{template "head" .}}
<main>
<div class="card">
<h1>Тарифы и оплата</h1>
{{if .Message}}<div class="msg">{{.Message}}</div>{{end}}
<div class="legend">Тариф задаёт лимиты проекта: пользователи, запуски в сутки, срок хранения, SCA и DAST. Платёж продлевает оплату проекта.</div>
<table>
<thead><tr><th>Тариф</th><th>Цена</th><th>Пользователей</th><th>Запусков/сутки</th><th>Хранение</th><th>SCA / DAST</th></tr></thead>
<tbody>
{{range .Plans}}
<tr><td><strong>{{.Name}}</strong> <code>{{.ID}}</code></td><td>{{if .PriceMonth}}{{.PriceMonth}} ₽/мес{{else}}бесплатно{{end}}</td><td>{{.Users}}</td><td>{{.RunsPerDay}}</td><td>{{.RetDays}} дн. / {{.RetRuns}}</td><td>{{if .SCA}}да{{else}}нет{{end}} / {{if .DAST}}да{{else}}нет{{end}}</td></tr>
{{end}}
</tbody></table>
</div>

<div class="card">
<h2>Проекты</h2>
<table>
<thead><tr><th>Проект</th><th>Тариф</th><th>Оплачено до</th><th>Статус</th><th>Пользователей</th><th>Записать платёж</th></tr></thead>
<tbody>
{{range .Rows}}
<tr>
<td>{{.Project.Name}}</td>
<td><form method="post" action="{{url "/admin/projects/"}}{{.Project.ID}}/plan" class="stack" style="margin:0">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<select name="plan">{{range $.Plans}}<option value="{{.ID}}" {{if eq .ID $.Plan.ID}}selected{{end}}>{{.Name}}</option>{{end}}</select>
<button type="submit">сменить</button>
</form></td>
<td class="muted">{{if .Project.PaidUntil.IsZero}}—{{else}}{{date .Project.PaidUntil}}{{end}}</td>
<td>{{if .Active}}<span class="chip sev-low">активен{{if .DaysLeft}} · {{.DaysLeft}} дн.{{end}}</span>{{else}}<span class="chip sev-crit">не оплачен</span>{{end}}</td>
<td>{{.Users}}</td>
<td><form method="post" action="{{url "/admin/projects/"}}{{.Project.ID}}/payment" class="stack" style="margin:0">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input name="amount" type="number" min="1" placeholder="₽" style="width:90px" required>
<input name="months" type="number" min="1" max="24" placeholder="мес" style="width:70px" required>
<input name="method" placeholder="способ" style="width:110px">
<input name="comment" placeholder="комментарий" style="width:150px">
<button type="submit">записать</button>
</form></td>
</tr>
{{end}}
</tbody></table>
</div>

<div class="card">
<h2>Журнал платежей</h2>
{{if .Payments}}
<table>
<thead><tr><th>Когда</th><th>Проект</th><th>Сумма</th><th>Период</th><th>Способ</th><th>Кто</th><th>Комментарий</th></tr></thead>
<tbody>
{{range .Payments}}
<tr><td class="muted">{{date .CreatedAt}}</td><td><code>{{.ProjectID}}</code></td><td>{{.Amount}} ₽</td><td>{{.Months}} мес.</td><td class="muted">{{if .Method}}{{.Method}}{{else}}—{{end}}</td><td class="muted">{{.Actor}}</td><td class="muted">{{if .Comment}}{{.Comment}}{{else}}—{{end}}</td></tr>
{{end}}
</tbody></table>
{{else}}<div class="empty">Платежей пока нет.</div>{{end}}
</div>
</main>{{template "foot"}}{{end}}
`
