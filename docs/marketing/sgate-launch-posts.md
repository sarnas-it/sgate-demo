# SGATE: посты для запуска

Ссылки с UTM, чтобы видеть, откуда пришли. Базовый адрес:
`https://sarnas.ru/products/sgate`.

- Telegram: `?utm_source=telegram&utm_medium=social&utm_campaign=sgate_launch`
- VK: `?utm_source=vk&utm_medium=social&utm_campaign=sgate_launch`
- LinkedIn: `?utm_source=linkedin&utm_medium=social&utm_campaign=sgate_launch`
- Habr: `?utm_source=habr&utm_medium=social&utm_campaign=sgate_launch`

## Telegram, короткий (канал Сарнаса)

> Мы собрали SGATE — гейт безопасности для CI/CD.
>
> Обычный сканер пишет «B404: subprocess call» и уходит. Разработчик не
> понимает, что делать, гейт отключают, отчёт никто не читает.
>
> SGATE делает наоборот:
> — объясняет находку по-русски: что это, почему опасно, что делать;
> — показывает строку кода и стандарт: OWASP WSTG, ASVS, CWE;
> — проверяет не только код: зависимости, права доступа, открытые ручки,
>   слабый вход;
> — блокирует критичное в PR и собирает отчёт по проекту одним PDF.
>
> Работает с GitHub Actions, GitLab, Gitea/Forgejo, Jenkins.
> Первый пилот — бесплатно, 30 дней.
>
> Подробнее: https://sarnas.ru/products/sgate?utm_source=telegram&utm_medium=social&utm_campaign=sgate_launch

## Telegram, личный (история)

> Полгода мы делали инструмент, который сами хотели бы видеть в своих
> проектах.
>
> Проблема не в том, что сканеры не находят уязвимости. Проблема в том, что
> с их выводом нельзя работать: правило, файл, строка — и всё. Что это
> значит, чем грозит и что делать — догадайся сам.
>
> SGATE добавляет слой, которого не хватает: человеческое объяснение,
> рекомендация, стандарт и доказательство. Для DAST — запрос и ответ, а не
> «возможна уязвимость».
>
> Плюс жёсткое правило: динамические проверки — только на согласованном
> стенде. Никакого сканирования чужих сайтов.
>
> Первому клиенту отдаём пилот бесплатно: нужен реальный репозиторий и
> обратная связь, а не звёзды на GitHub.
>
> https://sarnas.ru/products/sgate?utm_source=telegram&utm_medium=social&utm_campaign=sgate_launch

## VK

> **Сканеры безопасности не читают. Мы сделали так, чтобы читали.**
>
> В любом CI можно включить анализатор. Через неделю его отключают: сотни
> находок вида «B404» ничего не говорят разработчику, а бизнесу — о рисках.
>
> SGATE — гейт безопасности кода и приложений:
>
> ✅ SAST для Go, Python, PHP, TypeScript: находка с русским описанием,
>    причиной и рекомендацией;
> ✅ зависимости: уязвимые пакеты и версии с исправлением;
> ✅ DAST: матрица ролей (IDOR), открытые ручки, перебор пароля — только на
>    согласованном стенде, с запросом и ответом;
> ✅ стандарты: OWASP WSTG v4.2, ASVS 5.0, CWE, Top 10 2021;
> ✅ отчёт по проекту одним PDF: SAST + зависимости + DAST + покрытие WSTG.
>
> Интеграция: GitHub Actions, GitLab CI, Gitea/Forgejo, Jenkins.
> Первый пилот — бесплатно, 30 дней.
>
> Подробнее и демо: https://sarnas.ru/products/sgate?utm_source=vk&utm_medium=social&utm_campaign=sgate_launch
>
> #информационнаябезопасность #devsecops #sast #dast #ci

## LinkedIn

> **Security tooling should explain, not just report.**
>
> We built SGATE after watching teams disable scanners: hundreds of
> findings like “B404: subprocess call” with no context, no remediation,
> no link to a standard. A gate nobody understands gets switched off.
>
> SGATE turns a finding into a decision: plain-language explanation, why
> it matters, what to do, and the exact line of code. For DAST, every
> deviation comes with the request and response — not a guess.
>
> Inside: SAST for Go/Python/PHP/TypeScript, offline SCA (OSV), DAST with
> a role matrix (IDOR), unauthenticated endpoint discovery and weak-login
> checks — only against an agreed staging target. Findings map to OWASP
> WSTG, ASVS 5.0, CWE and Top 10. Reports: one PDF per project.
>
> CI: GitHub Actions, GitLab, Gitea/Forgejo, Jenkins.
> First pilot is free for 30 days.
>
> https://sarnas.ru/products/sgate?utm_source=linkedin&utm_medium=social&utm_campaign=sgate_launch

## Habr: тизер и план статьи

Тизер (в профиль/дайджест):

> Почему сканеры безопасности отключают через неделю — и что мы сделали,
> чтобы этого не происходило. Разбор на примере собственного гейта: SAST,
> зависимости, DAST и отчёт, который можно отдать клиенту.

Статья (план):

1. Проблема: находка без решения. Пример вывода Bandit/gosec.
2. Что должно быть в находке: описание, причина, рекомендация, стандарт.
3. Почему «просто добавить LLM» недостаточно: нужна воспроизводимость.
4. DAST без вранья: матрица ролей, запрос/ответ, согласованный стенд.
5. Отчёт: PDF + SARIF, покрытие WSTG и честные пробелы.
6. Что дальше и как попробовать.

В конце — ссылка с UTM и приглашение на бесплатный пилот.

## X / Twitter (тред)

1/ Сканеры безопасности не читают. Не потому что разработчикам всё равно,
   а потому что «B404: subprocess call» — это не задача, это шум.
2/ Мы собрали SGATE: находка = что это + почему опасно + что делать + строка
   кода + пункт OWASP. Для DAST — запрос и ответ, а не «возможно».
3/ Внутри: SAST (Go/Python/PHP/TS), SCA по офлайн-базе OSV, DAST по
   согласованному стенду (IDOR, открытые ручки, слабый вход).
4/ Отчёт по проекту одним PDF. CI: GitHub Actions, GitLab, Gitea, Jenkins.
   Первый пилот бесплатно.
   https://sarnas.ru/products/sgate?utm_source=x&utm_medium=social&utm_campaign=sgate_launch

## Профильные сообщества

Где уместно (по правилам сообщества, без спама):

- Telegram-чаты DevSecOps/AppSec и языковые (Go, Python) — только в дни
  «покажи проект», с вопросом и готовностью ответить;
- OWASP-сообщества — с техническим разбором, не с рекламой;
- Habr — статья, а не репост поста;
- LinkedIn-группы по AppSec.

Правило: сначала польза (разбор, чек-лист, ответ), ссылка — в конце.

## Календарь на неделю

| День | Канал | Материал |
|---|---|---|
| пн | Telegram | короткий пост |
| вт | VK | развёрнутый пост |
| ср | LinkedIn | англоязычный |
| чт | Habr | статья (или тизер) |
| пт | Telegram | история + приглашение на пилот |

## Что проверить перед публикацией

- [ ] ссылка открывается и UTM на месте;
- [ ] нет обещаний «полной безопасности» и слова «пентест» как услуги;
- [ ] указано, что DAST — только по согласованному стенду;
- [ ] в посте есть один призыв (пилот/демо/вопрос), а не три;
- [ ] картинка 1200×630 с лисёнком/брендом — по правилам Дзена и каналов.
