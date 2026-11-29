package cabinet

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"code.sarnas.ru/sgate/internal/dast"
	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

const sessionCookie = "sgate_session"

// Server — HTTP-слой кабинета.
type Server struct {
	store *FileStore
	tmpl  *template.Template
	base  string
}

func normalizeBase(base string) string {
	base = strings.TrimSpace(base)
	if base == "" || base == "/" {
		return ""
	}
	if !strings.HasPrefix(base, "/") {
		base = "/" + base
	}
	return strings.TrimSuffix(base, "/")
}

// NewServer собирает сервер.
func NewServer(store *FileStore, base string) (*Server, error) {
	if store == nil {
		return nil, fmt.Errorf("cabinet: store не задан")
	}
	base = normalizeBase(base)
	t, err := template.New("cabinet").Funcs(template.FuncMap{
		"date":     func(t time.Time) string { return t.Local().Format("02.01.2006 15:04") },
		"sevLabel": severityLabel,
		"sevClass": severityClass,
		"short": func(s string, n int) string {
			if len(s) <= n {
				return s
			}
			return s[:n] + "…"
		},
		"url":           func(path string) string { return base + path },
		"describe":      Describe,
		"analyzerName":  AnalyzerName,
		"analyzerAbout": AnalyzerAbout,
		"base":          func(p string) string { return filepath.Base(p) },
		"endpoint":      endpoint,
		"curl":          curlCommand,
		"refs":          func(f sarif.Finding) string { return dast.RefLine(f.Refs) },
		"statusClass":   statusClass,
		"codeURL":       codeURL,
		"why":           func(f sarif.Finding) string { w, _ := Explain(f); return w },
		"fix":           func(f sarif.Finding) string { _, x := Explain(f); return x },
		"hasProject": func(list []string, id string) bool {
			for _, v := range list {
				if v == id {
					return true
				}
			}
			return false
		},
	}).Parse(templates)
	if err != nil {
		return nil, fmt.Errorf("cabinet: шаблоны: %w", err)
	}
	return &Server{store: store, tmpl: t, base: base}, nil
}

// Handler возвращает маршруты.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)

	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("GET /runs/{id}", s.handleRunPage)
	mux.HandleFunc("GET /sca/{id}", s.handleSCAPage)

	mux.HandleFunc("GET /projects", s.handleProjects)
	mux.HandleFunc("GET /projects/{id}", s.handleProjectPage)
	mux.HandleFunc("GET /projects/{id}/checklist.md", s.handleProjectChecklist)
	mux.HandleFunc("POST /projects", s.handleCreateProject)
	mux.HandleFunc("POST /projects/{id}/rotate", s.handleRotate)

	mux.HandleFunc("GET /admin/users", s.handleUsers)
	mux.HandleFunc("POST /admin/users", s.handleCreateUser)
	mux.HandleFunc("GET /admin/users/{id}", s.handleUserProjects)
	mux.HandleFunc("POST /admin/users/{id}/projects", s.handleSetUserProjects)

	mux.HandleFunc("POST /api/v1/runs", s.handleIngest)
	mux.HandleFunc("POST /api/v1/sca", s.handleSCAIngest)
	mux.HandleFunc("POST /api/v1/dast", s.handleDASTIngest)
	mux.HandleFunc("GET /api/v1/runs", s.handleListAPI)
	mux.HandleFunc("GET /api/v1/runs/{id}", s.handleGetAPI)
	return mux
}

// --- аутентификация ---

func (s *Server) currentUser(r *http.Request) (User, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return User{}, false
	}
	return s.store.SessionUser(c.Value)
}

func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) (User, bool) {
	u, ok := s.currentUser(r)
	if ok {
		return u, true
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return User{}, false
	}
	http.Redirect(w, r, s.base+"/login", http.StatusSeeOther)
	return User{}, false
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (User, bool) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return User{}, false
	}
	if u.Role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return User{}, false
	}
	return u, true
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentUser(r); ok {
		http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
		return
	}
	s.render(w, "login", map[string]any{"Title": "Вход", "Error": r.URL.Query().Get("error") != "", "IsAdmin": false})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	u, err := s.store.Authenticate(r.FormValue("email"), r.FormValue("password"))
	if err != nil {
		http.Redirect(w, r, s.base+"/login?error=1", http.StatusSeeOther)
		return
	}
	token, err := s.store.CreateSession(u.ID)
	if err != nil {
		http.Error(w, "session", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     s.cookiePath(),
		MaxAge:   int((12 * time.Hour).Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secureRequest(r),
	})
	http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.store.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: s.cookiePath(), MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureRequest(r),
	})
	http.Redirect(w, r, s.base+"/login", http.StatusSeeOther)
}

func (s *Server) cookiePath() string {
	if s.base == "" {
		return "/"
	}
	return s.base
}

func (s *Server) secureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// --- страницы ---

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	projects := s.store.ProjectsFor(u)
	ids := make([]string, 0, len(projects))
	byID := map[string]Project{}
	for _, p := range projects {
		ids = append(ids, p.ID)
		byID[p.ID] = p
	}
	list, err := s.store.ListRuns(ids, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sums := make([]summary, 0, len(list))
	for _, run := range list {
		sums = append(sums, summarize(run, byID))
	}
	var sca []SCAStats
	for _, p := range projects {
		if rep, ok := s.store.SCA(p.ID); ok {
			st := rep.Stats()
			st.ProjectID, st.Project = p.ID, p.Name
			sca = append(sca, st)
		}
	}
	s.render(w, "index", map[string]any{
		"Title": "Запуски SGATE", "User": u, "Runs": sums, "SCA": sca,
		"IsAdmin": u.Role == "admin",
	})
}

func (s *Server) handleRunPage(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	run, project, err := s.store.FindRunWithProject(u, r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sca, hasSCA := s.store.SCA(project.ID)
	scaStats := sca.Stats()
	scaStats.ProjectID, scaStats.Project = project.ID, project.Name
	others, _ := s.store.ListRuns([]string{project.ID}, 6)
	otherRuns := make([]summary, 0, len(others))
	for _, o := range others {
		if o.Meta.ID == run.Meta.ID {
			continue
		}
		otherRuns = append(otherRuns, summarize(o, map[string]Project{project.ID: project}))
	}
	findings := sortedFindings(run.Findings)
	s.render(w, "run", map[string]any{
		"Title":     project.Name + " · " + run.Meta.ID,
		"User":      u,
		"Run":       run,
		"Repo":      displayRepo(run.Meta.Repo),
		"Project":   project,
		"Summary":   summarize(run, nil),
		"Findings":  findings,
		"HasSCA":    hasSCA,
		"SCA":       sca,
		"SCAStats":  scaStats,
		"SCARows":   scaRows(sca),
		"OtherRuns": otherRuns,
		"IsAdmin":   u.Role == "admin",
	})
}

func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	s.renderProjects(w, u, "", "")
}

func (s *Server) renderProjects(w http.ResponseWriter, u User, newToken, message string) {
	s.render(w, "projects", map[string]any{
		"Title": "Проекты", "User": u, "IsAdmin": true,
		"Projects": s.store.ListProjects(), "NewToken": newToken, "Message": message,
	})
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	p, token, err := s.store.CreateProject(r.FormValue("name"), r.FormValue("repo"))
	if err != nil {
		s.renderProjects(w, u, "", err.Error())
		return
	}
	s.renderProjects(w, u, token, "Проект создан: "+p.Name+". Токен показывается один раз.")
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	token, err := s.store.RotateToken(r.PathValue("id"))
	if err != nil {
		s.renderProjects(w, u, "", err.Error())
		return
	}
	s.renderProjects(w, u, token, "Токен обновлён; старый больше не принимает запуски.")
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	s.renderUsers(w, u, "")
}

func (s *Server) renderUsers(w http.ResponseWriter, u User, message string) {
	s.render(w, "users", map[string]any{
		"Title": "Пользователи", "User": u, "IsAdmin": true,
		"Users": s.store.ListUsers(), "Projects": s.store.ListProjects(), "Message": message,
	})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	_, err := s.store.CreateUser(r.FormValue("email"), r.FormValue("password"),
		r.FormValue("role"), r.Form["projects"])
	if err != nil {
		s.renderUsers(w, u, err.Error())
		return
	}
	s.renderUsers(w, u, "Пользователь создан.")
}

func (s *Server) handleUserProjects(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var target *User
	for _, candidate := range s.store.ListUsers() {
		if candidate.ID == r.PathValue("id") {
			c := candidate
			target = &c
			break
		}
	}
	if target == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if err := s.store.SetUserProjects(target.ID, r.Form["projects"]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	s.render(w, "user", map[string]any{
		"Title": "Проекты пользователя", "User": u, "IsAdmin": true,
		"Target": target, "Projects": s.store.ListProjects(),
	})
}

func (s *Server) handleSetUserProjects(w http.ResponseWriter, r *http.Request) {
	s.handleUserProjects(w, r)
}

// --- API ---

func (s *Server) projectFromToken(r *http.Request) (Project, bool) {
	token := strings.TrimSpace(r.Header.Get("X-Sgate-Token"))
	if token == "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}
	}
	return s.store.ProjectByToken(token)
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	project, ok := s.projectFromToken(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	var run runs.Run
	if err := json.NewDecoder(r.Body).Decode(&run); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	saved, err := s.store.SaveRun(project.ID, run)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"id": saved.Meta.ID, "project": project.ID})
}

func (s *Server) handleSCAIngest(w http.ResponseWriter, r *http.Request) {
	project, ok := s.projectFromToken(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	rep, err := s.store.SaveSCA(project.ID, raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"project": project.ID, "vulnerable": len(rep.Vulnerable)})
}

func (s *Server) handleDASTIngest(w http.ResponseWriter, r *http.Request) {
	project, ok := s.projectFromToken(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	rep, err := s.store.SaveDAST(project.ID, raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"project": project.ID, "findings": len(rep.Findings)})
}

func sortedFindings(in []sarif.Finding) []sarif.Finding {
	findings := append([]sarif.Finding(nil), in...)
	sort.SliceStable(findings, func(i, j int) bool {
		if rank(findings[i].Severity) != rank(findings[j].Severity) {
			return rank(findings[i].Severity) > rank(findings[j].Severity)
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
	return findings
}

func (s *Server) handleProjectPage(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var project *Project
	for _, p := range s.store.ProjectsFor(u) {
		if p.ID == r.PathValue("id") {
			c := p
			project = &c
			break
		}
	}
	if project == nil {
		http.NotFound(w, r)
		return
	}
	projectRuns, _ := s.store.ListRuns([]string{project.ID}, 10)
	sums := make([]summary, 0, len(projectRuns))
	byID := map[string]Project{project.ID: *project}
	for _, run := range projectRuns {
		sums = append(sums, summarize(run, byID))
	}
	sca, hasSCA := s.store.SCA(project.ID)
	scaStats := sca.Stats()
	scaStats.ProjectID, scaStats.Project = project.ID, project.Name
	dastRep, hasDAST := s.store.DAST(project.ID)
	var latest *runs.Run
	var latestFindings []sarif.Finding
	latestMore := false
	if len(projectRuns) > 0 {
		if full, err := s.store.GetRun(project.ID, projectRuns[0].Meta.ID); err == nil {
			latest = &full
			latestFindings = sortedFindings(full.Findings)
			if len(latestFindings) > 20 {
				latestFindings = latestFindings[:20]
				latestMore = true
			}
		}
	}
	s.render(w, "project", map[string]any{
		"Title": project.Name, "User": u, "IsAdmin": u.Role == "admin",
		"Project": project, "Runs": sums,
		"HasSCA": hasSCA, "SCA": sca, "SCAStats": scaStats, "SCARows": scaRows(sca),
		"HasDAST": hasDAST, "DAST": dastRep, "DASTStats": dastRep.Stats(),
		"WGTCoverage": dast.Checklist(dastRep.Findings, dastRep.Scanners),
		"Latest":      latest, "LatestFindings": latestFindings, "LatestMore": latestMore,
	})
}

// handleProjectChecklist отдаёт чек-лист WSTG по последнему DAST-отчёту:
// его прикладывают к письму пентестеру вместе с находками.
func (s *Server) handleProjectChecklist(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var project *Project
	for _, p := range s.store.ProjectsFor(u) {
		if p.ID == r.PathValue("id") {
			c := p
			project = &c
			break
		}
	}
	if project == nil {
		http.NotFound(w, r)
		return
	}
	rep, found := s.store.DAST(project.ID)
	if !found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+project.ID+`-checklist.md"`)
	items := dast.Checklist(rep.Findings, rep.Scanners)
	if err := dast.WriteChecklist(w, project.Name, items); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleSCAPage(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var project *Project
	for _, p := range s.store.ProjectsFor(u) {
		if p.ID == r.PathValue("id") {
			c := p
			project = &c
			break
		}
	}
	if project == nil {
		http.NotFound(w, r)
		return
	}
	rep, found := s.store.SCA(project.ID)
	if !found {
		http.NotFound(w, r)
		return
	}
	rows := scaRows(rep)
	st := rep.Stats()
	st.ProjectID, st.Project = project.ID, project.Name
	s.render(w, "sca", map[string]any{
		"Title": project.Name + " · зависимости", "User": u, "IsAdmin": u.Role == "admin",
		"Project": project, "Report": rep, "Stats": st, "Rows": rows,
	})
}

type scaRow struct {
	Severity, Package, Version, Advisory, Summary, Fixed string
}

func scaRows(rep SCAReport) []scaRow {
	var rows []scaRow
	for _, pkg := range rep.Vulnerable {
		for _, adv := range pkg.Advisories {
			rows = append(rows, scaRow{
				Severity: adv.Severity, Package: pkg.Name, Version: pkg.Version,
				Advisory: adv.ID, Summary: adv.Summary, Fixed: strings.Join(adv.Fixed, ", "),
			})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return rankSCA(rows[i].Severity) > rankSCA(rows[j].Severity)
	})
	return rows
}

func rankSCA(sev string) int {
	switch normalizeSCA(sev) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func (s *Server) handleListAPI(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	projects := s.store.ProjectsFor(u)
	ids := make([]string, 0, len(projects))
	byID := map[string]Project{}
	for _, p := range projects {
		ids = append(ids, p.ID)
		byID[p.ID] = p
	}
	list, err := s.store.ListRuns(ids, limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]summary, 0, len(list))
	for _, run := range list {
		out = append(out, summarize(run, byID))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) handleGetAPI(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	run, err := s.store.FindRun(u, r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(run)
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// summary — строка списка запусков.
type summary struct {
	ID        string
	ProjectID string
	Project   string
	Repo      string
	Commit    string
	Started   time.Time
	Total     int
	Critical  int
	High      int
	Medium    int
	Low       int
	Failed    []string
	Analyzers int
}

func summarize(run runs.Run, byID map[string]Project) summary {
	s := summary{
		ID:        run.Meta.ID,
		Repo:      displayRepo(run.Meta.Repo),
		Commit:    run.Meta.Commit,
		Started:   run.Meta.Started,
		Total:     len(run.Findings),
		Failed:    run.Meta.Failed,
		Analyzers: len(run.Meta.Analyzers),
	}
	for _, f := range run.Findings {
		switch normalize(f.Severity) {
		case "critical":
			s.Critical++
		case "high":
			s.High++
		case "medium":
			s.Medium++
		case "low":
			s.Low++
		}
	}
	if byID != nil {
		if p, ok := byID[run.Meta.Project]; ok {
			s.ProjectID, s.Project = p.ID, p.Name
		}
	}
	return s
}

// statusClass — цвет статуса в чек-листе WSTG.
func statusClass(status string) string {
	switch status {
	case "проверено":
		return "sev-low"
	case "находки":
		return "sev-high"
	case "частично":
		return "sev-med"
	default:
		return "sev-info"
	}
}

// endpoint показывает метод и путь запроса: для DAST нет «файла:строки»,
// а «2:1» из URL читается как номер строки и сбивает с толку.
func endpoint(e *sarif.Evidence) string {
	if e == nil {
		return ""
	}
	u, err := url.Parse(e.URL)
	if err != nil {
		return e.URL
	}
	p := u.Path
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	if e.Method == "" {
		return p
	}
	return e.Method + " " + p
}

// curlCommand собирает команду для воспроизведения находки руками:
// тестировщику нужен готовый запрос, а не описание «сходите на ручку».
func curlCommand(e *sarif.Evidence) string {
	if e == nil || e.URL == "" {
		return ""
	}
	method := e.Method
	if method == "" {
		method = http.MethodGet
	}
	parts := []string{"curl -sS -i -X " + method + " " + shellArg(e.URL)}
	keys := make([]string, 0, len(e.RequestHeaders))
	for k := range e.RequestHeaders {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, "-H "+shellArg(k+": "+e.RequestHeaders[k]))
	}
	if e.RequestBody != "" {
		parts = append(parts, "--data-raw "+shellArg(e.RequestBody))
	}
	return strings.Join(parts, " \\\n  ")
}

// shellArg цитирует аргумент двойными кавычками, оставляя ${VAR}
// подстановкой: тестировщик подставит свой токен. Остальные «$» — литералы.
func shellArg(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\', '"', '`':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '$':
			if i+1 < len(s) && s[i+1] == '{' {
				b.WriteByte('$')
				continue
			}
			b.WriteString(`\$`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func displayRepo(repo string) string {
	if repo == "" {
		return "—"
	}
	if filepath.IsAbs(repo) || strings.HasPrefix(repo, "..") {
		return filepath.Base(filepath.Clean(repo))
	}
	return repo
}

func normalize(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(sev)
	default:
		return "other"
	}
}

func rank(sev string) int {
	switch normalize(sev) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func severityLabel(sev string) string {
	switch normalize(sev) {
	case "critical":
		return "Критично"
	case "high":
		return "Высокий"
	case "medium":
		return "Средний"
	case "low":
		return "Низкий"
	default:
		return "Инфо"
	}
}

func severityClass(sev string) string {
	switch normalize(sev) {
	case "critical":
		return "sev-crit"
	case "high":
		return "sev-high"
	case "medium":
		return "sev-med"
	case "low":
		return "sev-low"
	default:
		return "sev-info"
	}
}
