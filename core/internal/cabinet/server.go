package cabinet

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

// Server — HTTP-слой кабинета.
type Server struct {
	store Store
	token string
	tmpl  *template.Template
}

// NewServer собирает сервер. Пустой токен запрещён: анонимный приём
// запусков — это дыра, а не режим по умолчанию.
func NewServer(store Store, token string) (*Server, error) {
	if store == nil {
		return nil, fmt.Errorf("cabinet: store не задан")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("cabinet: нужен CABINET_INGEST_TOKEN")
	}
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
	}).Parse(templates)
	if err != nil {
		return nil, fmt.Errorf("cabinet: шаблоны: %w", err)
	}
	return &Server{store: store, token: token, tmpl: t}, nil
}

// Handler возвращает маршруты кабинета.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("POST /api/v1/runs", s.handleIngest)
	mux.HandleFunc("GET /api/v1/runs", s.handleListAPI)
	mux.HandleFunc("GET /api/v1/runs/{id}", s.handleGetAPI)
	mux.HandleFunc("GET /runs/{id}", s.handleRunPage)
	mux.HandleFunc("GET /", s.handleIndex)
	return mux
}

func (s *Server) authorized(r *http.Request) bool {
	tok := strings.TrimSpace(r.Header.Get("X-Sgate-Token"))
	if tok == "" {
		h := r.Header.Get("Authorization")
		if strings.HasPrefix(h, "Bearer ") {
			tok = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}
	}
	if tok == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) == 1
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	var run runs.Run
	if err := json.NewDecoder(r.Body).Decode(&run); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(run.Meta.Repo) == "" {
		http.Error(w, "meta.repo обязателен", http.StatusBadRequest)
		return
	}
	saved, err := s.store.Save(run)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"id": saved.Meta.ID})
}

func (s *Server) handleListAPI(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.store.List(limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]summary, 0, len(list))
	for _, run := range list {
		out = append(out, summarize(run))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) handleGetAPI(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.Get(r.PathValue("id"))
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

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.List(50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sums := make([]summary, 0, len(list))
	for _, run := range list {
		sums = append(sums, summarize(run))
	}
	s.render(w, "index", map[string]any{"Runs": sums, "Title": "Запуски SGATE"})
}

func (s *Server) handleRunPage(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.Get(r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	findings := append([]sarif.Finding(nil), run.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		if rank(findings[i].Severity) != rank(findings[j].Severity) {
			return rank(findings[i].Severity) > rank(findings[j].Severity)
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
	s.render(w, "run", map[string]any{
		"Run":        run,
		"Summary":    summarize(run),
		"Findings":   findings,
		"ByAnalyzer": byAnalyzer(run.Findings),
		"Title":      run.Meta.Repo + " · " + run.Meta.ID,
	})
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

func summarize(run runs.Run) summary {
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
	return s
}

// displayRepo показывает имя проекта, а не локальный путь сканирования.
func displayRepo(repo string) string {
	if repo == "" {
		return "—"
	}
	if filepath.IsAbs(repo) || strings.HasPrefix(repo, "..") {
		return filepath.Base(filepath.Clean(repo))
	}
	return repo
}

func byAnalyzer(findings []sarif.Finding) []struct {
	Name string
	N    int
} {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Analyzer]++
	}
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]struct {
		Name string
		N    int
	}, 0, len(names))
	for _, n := range names {
		out = append(out, struct {
			Name string
			N    int
		}{n, counts[n]})
	}
	return out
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
