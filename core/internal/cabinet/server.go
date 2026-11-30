package cabinet

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"code.sarnas.ru/sgate/internal/dast"
	"code.sarnas.ru/sgate/internal/report"
	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

const (
	sessionCookie = "sgate_session"
	twoFACookie   = "sgate_2fa"
)

// ConsentVersion — версия согласия на обработку ПДн. Меняется вместе с
// документом; после смены пользователи подтверждают согласие заново.
const ConsentVersion = "2026-11-30"

// pending2FA — пароль проверен, но второй фактор ещё нет. Живёт 5 минут.
type pending2FA struct {
	UserID   string
	Expires  time.Time
	Attempts int
}

// Server — HTTP-слой кабинета.
type Server struct {
	store   *FileStore
	tmpl    *template.Template
	base    string
	guard   *loginGuard
	audit   *auditLog
	metrics *metrics

	ingestDaily int
	quotaMu     sync.Mutex
	quotaDay    string
	quota       map[string]int

	twoFAMu sync.Mutex
	twoFA   map[string]pending2FA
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
	return &Server{
		store: store, tmpl: t, base: base,
		guard:       newLoginGuard(envInt("SGATE_LOGIN_MAX", 10), envDuration("SGATE_LOGIN_WINDOW", 15*time.Minute)),
		audit:       newAuditLog(store.Dir()),
		metrics:     newMetrics(),
		ingestDaily: envInt("SGATE_INGEST_DAILY", 200),
		quota:       map[string]int{},
		twoFA:       map[string]pending2FA{},
	}, nil
}

// observe собирает метрики и пишет журнал доступа JSON-строками в stdout.
func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		s.metrics.incHTTP(r.Method, rec.status)
		if r.URL.Path != "/healthz" && r.URL.Path != "/metrics" {
			slog.Info("http",
				"method", r.Method,
				"path", r.URL.Path,
				"status", rec.status,
				"ms", time.Since(start).Milliseconds(),
				"ip", clientIP(r),
			)
		}
	})
}

// envInt читает целое из окружения, иначе — значение по умолчанию.
func envInt(name string, def int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name))); err == nil && v > 0 {
		return v
	}
	return def
}

// envDuration читает длительность из окружения.
func envDuration(name string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(strings.TrimSpace(os.Getenv(name))); err == nil && v > 0 {
		return v
	}
	return def
}

// Handler возвращает маршруты.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("GET /consent", s.handleConsentPage)
	mux.HandleFunc("POST /consent", s.post(s.handleConsentSubmit))

	mux.HandleFunc("GET /login/2fa", s.handle2FAPage)
	mux.HandleFunc("POST /login/2fa", s.post(s.handle2FASubmit))
	mux.HandleFunc("GET /reset/{token}", s.handleResetPage)
	mux.HandleFunc("POST /reset/{token}", s.post(s.handleResetSubmit))
	mux.HandleFunc("POST /login", s.post(s.handleLogin))
	mux.HandleFunc("POST /logout", s.post(s.handleLogout))

	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("GET /runs/{id}", s.handleRunPage)
	mux.HandleFunc("GET /runs/{id}/report.pdf", s.handleRunExport("pdf"))
	mux.HandleFunc("GET /runs/{id}/report.md", s.handleRunExport("md"))
	mux.HandleFunc("GET /runs/{id}/report.sarif", s.handleRunExport("sarif"))
	mux.HandleFunc("GET /sca/{id}", s.handleSCAPage)

	mux.HandleFunc("GET /projects", s.handleProjects)
	mux.HandleFunc("GET /projects/{id}", s.handleProjectPage)
	mux.HandleFunc("GET /projects/{id}/checklist.md", s.handleProjectChecklist)
	mux.HandleFunc("GET /projects/{id}/report.pdf", s.handleProjectReportPDF)
	mux.HandleFunc("GET /projects/{id}/connect", s.handleProjectConnect)
	mux.HandleFunc("POST /projects", s.post(s.handleCreateProject))
	mux.HandleFunc("POST /projects/{id}/rotate", s.post(s.handleRotate))

	mux.HandleFunc("GET /admin/users", s.handleUsers)
	mux.HandleFunc("POST /admin/users", s.post(s.handleCreateUser))
	mux.HandleFunc("GET /admin/users/{id}", s.handleUserProjects)
	mux.HandleFunc("POST /admin/users/{id}/projects", s.post(s.handleSetUserProjects))
	mux.HandleFunc("POST /admin/users/{id}/reset", s.post(s.handleCreateReset))
	mux.HandleFunc("POST /admin/users/{id}/status", s.post(s.handleUserStatus))
	mux.HandleFunc("GET /admin/audit", s.handleAudit)
	mux.HandleFunc("GET /admin/billing", s.handleBilling)
	mux.HandleFunc("POST /admin/projects/{id}/plan", s.post(s.handleSetPlan))
	mux.HandleFunc("POST /admin/projects/{id}/payment", s.post(s.handleAddPayment))

	mux.HandleFunc("GET /account", s.handleAccount)
	mux.HandleFunc("POST /account/password", s.post(s.handleChangePassword))
	mux.HandleFunc("POST /account/2fa/start", s.post(s.handle2FAStart))
	mux.HandleFunc("POST /account/2fa/enable", s.post(s.handle2FAEnable))
	mux.HandleFunc("POST /account/2fa/disable", s.post(s.handle2FADisable))

	mux.HandleFunc("POST /api/v1/runs", s.handleIngest)
	mux.HandleFunc("POST /api/v1/sca", s.handleSCAIngest)
	mux.HandleFunc("POST /api/v1/dast", s.handleDASTIngest)
	mux.HandleFunc("GET /api/v1/runs", s.handleListAPI)
	mux.HandleFunc("GET /api/v1/runs/{id}", s.handleGetAPI)

	mux.HandleFunc("GET /metrics", s.handleMetrics)
	return s.observe(s.consentGate(mux))
}

// needsConsent — пользователь не принимал текущую версию согласия.
func needsConsent(u User) bool {
	return u.ConsentVersion != ConsentVersion
}

// consentGate не пускает в кабинет без согласия на обработку ПДн.
// Исключения: сама страница согласия, выход, служебные и API-пути.
func (s *Server) consentGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/consent" || p == "/logout" || p == "/healthz" || p == "/metrics" ||
			strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/reset/") ||
			p == "/login" || p == "/login/2fa" {
			next.ServeHTTP(w, r)
			return
		}
		if u, ok := s.currentUser(r); ok && needsConsent(u) {
			http.Redirect(w, r, s.base+"/consent", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleConsentPage — отдельное согласие при первом входе.
func (s *Server) handleConsentPage(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	s.render(w, r, "consent", map[string]any{
		"Title": "Согласие на обработку персональных данных",
		"User":  u, "IsAdmin": u.Role == "admin", "Version": ConsentVersion,
	})
}

func (s *Server) handleConsentSubmit(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if r.FormValue("agree") != "on" {
		s.render(w, r, "consent", map[string]any{
			"Title": "Согласие на обработку персональных данных",
			"User":  u, "IsAdmin": u.Role == "admin", "Version": ConsentVersion,
			"Error": "Без согласия доступ к кабинету невозможен.",
		})
		return
	}
	if err := s.store.AcceptConsent(u.ID, ConsentVersion, clientIP(r)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "consent.accept", Target: ConsentVersion, Result: "ok"})
	http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
}

// --- аутентификация ---

func (s *Server) currentUser(r *http.Request) (User, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return User{}, false
	}
	u, ok := s.store.SessionUser(c.Value)
	if ok && u.Disabled {
		// Отключённый пользователь не должен дорабатывать старую сессию.
		s.store.DeleteSession(c.Value)
		return User{}, false
	}
	return u, ok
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

// takeIngest проверяет суточную квоту запусков на проект. Один токен не
// должен забивать диск: 200 запусков в сутки — уже аномалия для CI.
func (s *Server) takeIngest(projectID string, limit int) bool {
	// Тариф задаёт лимит, SGATE_INGEST_DAILY может только ужесточить его
	// (например, на время инцидента).
	if s.ingestDaily > 0 && (limit <= 0 || s.ingestDaily < limit) {
		limit = s.ingestDaily
	}
	if limit <= 0 {
		return true
	}
	day := time.Now().UTC().Format("2006-01-02")
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if s.quotaDay != day {
		s.quotaDay = day
		s.quota = map[string]int{}
	}
	if s.quota[projectID] >= limit {
		return false
	}
	s.quota[projectID]++
	return true
}

// RetentionOnce применяет политику хранения по тарифам проектов.
func (s *Server) RetentionOnce() {
	removed := 0
	for _, p := range s.store.ListProjects() {
		plan, err := PlanFor(p)
		if err != nil {
			continue
		}
		n, _ := s.store.CleanupProjectRetention(p.ID, time.Duration(plan.RetDays)*24*time.Hour, plan.RetRuns)
		removed += n
	}
	if removed == 0 {
		return
	}
	s.audit.Add(AuditEntry{Actor: "system", Action: "retention.cleanup",
		Result: fmt.Sprintf("removed=%d", removed)})
	slog.Info("retention", "removed", removed)
}

// RetentionLoop чистит запуски сразу и затем раз в сутки.
func (s *Server) RetentionLoop(interval time.Duration) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	s.RetentionOnce()
	t := time.NewTicker(interval)
	defer t.Stop()
	for range t.C {
		s.RetentionOnce()
	}
}

// handleMetrics отдаёт метрики Prometheus. Доступ — Bearer
// SGATE_METRICS_TOKEN или сессия администратора: счётчики не должны быть
// публичными.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(os.Getenv("SGATE_METRICS_TOKEN"))
	allowed := false
	if token != "" {
		h := r.Header.Get("Authorization")
		if strings.HasPrefix(h, "Bearer ") {
			got := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
			allowed = subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
		}
	}
	if !allowed {
		if u, ok := s.currentUser(r); ok && u.Role == "admin" {
			allowed = true
		}
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.metrics.write(w, s.store.Counts())
}

const csrfCookie = "sgate_csrf"

// csrfToken возвращает токен формы. Он лежит в HttpOnly-cookie и в скрытом
// поле: чужая страница не может прочитать cookie, поэтому не соберёт пару.
func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	token := randomToken(24)
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookie, Value: token, Path: s.cookiePath(),
		MaxAge: int((12 * time.Hour).Seconds()), HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: s.secureRequest(r),
	})
	return token
}

// csrfOK проверяет пару «cookie + поле формы».
func (s *Server) csrfOK(r *http.Request) bool {
	c, err := r.Cookie(csrfCookie)
	if err != nil || c.Value == "" {
		return false
	}
	if err := r.ParseForm(); err != nil {
		return false
	}
	got := r.FormValue("csrf")
	return subtle.ConstantTimeCompare([]byte(got), []byte(c.Value)) == 1
}

// post оборачивает изменяющий POST проверкой CSRF.
func (s *Server) post(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Форма не должна превращаться в способ залить память.
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if !s.csrfOK(r) {
			http.Error(w, "форма устарела: обновите страницу и повторите", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

// handleResetPage — форма нового пароля по одноразовой ссылке.
func (s *Server) handleResetPage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if !s.store.ResetValid(token) {
		s.render(w, r, "reset", map[string]any{
			"Title": "Сброс пароля", "Token": token, "IsAdmin": false,
			"Error": "Ссылка недействительна или истекла. Попросите администратора выпустить новую.",
		})
		return
	}
	s.render(w, r, "reset", map[string]any{"Title": "Сброс пароля", "Token": token, "IsAdmin": false})
}

func (s *Server) handleResetSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	token := r.PathValue("token")
	next, confirm := r.FormValue("new"), r.FormValue("confirm")
	if next != confirm {
		s.render(w, r, "reset", map[string]any{
			"Title": "Сброс пароля", "Token": token, "IsAdmin": false,
			"Error": "Пароль и подтверждение не совпадают.",
		})
		return
	}
	u, err := s.store.ConsumePasswordReset(token, next)
	if err != nil {
		s.render(w, r, "reset", map[string]any{
			"Title": "Сброс пароля", "Token": token, "IsAdmin": false,
			"Error": "Ссылка недействительна или истекла. Попросите администратора выпустить новую.",
		})
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "password.reset.use", Result: "ok"})
	http.Redirect(w, r, s.base+"/login?reset=1", http.StatusSeeOther)
}

// handleCreateReset выпускает одноразовую ссылку сброса (только admin).
func (s *Server) handleCreateReset(w http.ResponseWriter, r *http.Request) {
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
	token, expires, err := s.store.CreatePasswordReset(target.ID, time.Hour)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "password.reset.create", Target: target.Email, Result: "ok"})
	s.render(w, r, "user", map[string]any{
		"Title": "Проекты пользователя", "User": u, "IsAdmin": true,
		"Target": target, "Projects": s.store.ListProjects(),
		"ResetLink":    s.base + "/reset/" + token,
		"ResetExpires": expires.Local().Format("02.01.2006 15:04"),
	})
}

// newPending2FA создаёт короткую сессию ожидания второго фактора.
func (s *Server) newPending2FA(userID string) string {
	token := randomToken(24)
	s.twoFAMu.Lock()
	defer s.twoFAMu.Unlock()
	// Чистим просроченные заодно: их немного.
	now := time.Now()
	for k, p := range s.twoFA {
		if now.After(p.Expires) {
			delete(s.twoFA, k)
		}
	}
	s.twoFA[token] = pending2FA{UserID: userID, Expires: now.Add(5 * time.Minute)}
	return token
}

func (s *Server) takePending2FA(token string) (pending2FA, bool) {
	s.twoFAMu.Lock()
	defer s.twoFAMu.Unlock()
	p, ok := s.twoFA[token]
	if !ok || time.Now().After(p.Expires) {
		delete(s.twoFA, token)
		return pending2FA{}, false
	}
	return p, true
}

func (s *Server) failPending2FA(token string) int {
	s.twoFAMu.Lock()
	defer s.twoFAMu.Unlock()
	p, ok := s.twoFA[token]
	if !ok {
		return 0
	}
	p.Attempts++
	if p.Attempts >= 5 {
		delete(s.twoFA, token)
	} else {
		s.twoFA[token] = p
	}
	return p.Attempts
}

func (s *Server) clearPending2FA(token string) {
	s.twoFAMu.Lock()
	defer s.twoFAMu.Unlock()
	delete(s.twoFA, token)
}

func (s *Server) setTwoFACookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: twoFACookie, Value: value, Path: s.cookiePath(), MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureRequest(r),
	})
}

// handle2FAPage показывает форму кода после проверки пароля.
func (s *Server) handle2FAPage(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(twoFACookie)
	if err != nil {
		http.Redirect(w, r, s.base+"/login", http.StatusSeeOther)
		return
	}
	if _, ok := s.takePending2FA(c.Value); !ok {
		s.setTwoFACookie(w, r, "", -1)
		http.Redirect(w, r, s.base+"/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, "login2fa", map[string]any{"Title": "Второй фактор", "IsAdmin": false})
}

func (s *Server) handle2FASubmit(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(twoFACookie)
	if err != nil {
		http.Redirect(w, r, s.base+"/login", http.StatusSeeOther)
		return
	}
	pending, ok := s.takePending2FA(c.Value)
	if !ok {
		s.setTwoFACookie(w, r, "", -1)
		http.Redirect(w, r, s.base+"/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	u, ok := s.store.UserByID(pending.UserID)
	if !ok {
		s.clearPending2FA(c.Value)
		s.setTwoFACookie(w, r, "", -1)
		http.Redirect(w, r, s.base+"/login", http.StatusSeeOther)
		return
	}
	good, err := s.store.CheckTOTP(u.ID, r.FormValue("code"))
	if err != nil || !good {
		n := s.failPending2FA(c.Value)
		// Ошибки второго фактора считаются в общий лимит входа: иначе
		// пароль можно перебирать коды бесконечно, перелогиниваясь.
		s.guard.Fail(clientIP(r), u.Email)
		s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "login.2fa.failed", Result: "401"})
		if n >= 5 {
			s.setTwoFACookie(w, r, "", -1)
			http.Redirect(w, r, s.base+"/login?error=1", http.StatusSeeOther)
			return
		}
		s.render(w, r, "login2fa", map[string]any{
			"Title": "Второй фактор", "IsAdmin": false,
			"Error": "Неверный код. Осталось попыток: " + strconv.Itoa(5-n) + ".",
		})
		return
	}
	token, err := s.store.CreateSession(u.ID)
	if err != nil {
		http.Error(w, "session", http.StatusInternalServerError)
		return
	}
	s.clearPending2FA(c.Value)
	s.guard.Reset(clientIP(r), u.Email)
	s.setTwoFACookie(w, r, "", -1)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: s.cookiePath(),
		MaxAge: int((12 * time.Hour).Seconds()), HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: s.secureRequest(r),
	})
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "login.success", Result: "2fa"})
	http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentUser(r); ok {
		http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
		return
	}
	s.render(w, r, "login", map[string]any{
		"Title": "Вход", "Error": r.URL.Query().Get("error") != "",
		"Reset": r.URL.Query().Get("reset") == "1", "IsAdmin": false,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	email := strings.TrimSpace(r.FormValue("email"))
	ip := clientIP(r)
	// Перебор: после N неудач ключ (адрес или учётка) закрыт на окно.
	if wait, blocked := s.guard.Blocked(ip, email); blocked {
		s.metrics.incLoginBlocked()
		s.audit.Add(AuditEntry{Actor: email, IP: ip, Action: "login.blocked", Result: "429"})
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, "login", map[string]any{
			"Title": "Вход", "Error": true, "IsAdmin": false,
			"Message": "Слишком много попыток входа. Повторите через " + humanWait(wait) + ".",
		})
		return
	}
	u, err := s.store.Authenticate(email, r.FormValue("password"))
	if err != nil {
		s.guard.Fail(ip, email)
		s.metrics.incLoginFailed()
		s.audit.Add(AuditEntry{Actor: email, IP: ip, Action: "login.failure", Result: "401"})
		http.Redirect(w, r, s.base+"/login?error=1", http.StatusSeeOther)
		return
	}
	s.guard.Reset(ip, email)
	if u.TOTPEnabled {
		pending := s.newPending2FA(u.ID)
		s.setTwoFACookie(w, r, pending, 300)
		s.audit.Add(AuditEntry{Actor: u.Email, IP: ip, Action: "login.2fa.required", Result: "302"})
		http.Redirect(w, r, s.base+"/login/2fa", http.StatusSeeOther)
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
	s.audit.Add(AuditEntry{Actor: u.Email, IP: ip, Action: "login.success", Result: "200"})
	http.Redirect(w, r, s.base+"/", http.StatusSeeOther)
}

// humanWait — «15 минут» вместо «900s».
func humanWait(d time.Duration) string {
	d = d.Round(time.Minute)
	if d < time.Minute {
		return "минуту"
	}
	m := int(d / time.Minute)
	switch {
	case m%10 == 1 && m%100 != 11:
		return strconv.Itoa(m) + " минуту"
	case m%10 >= 2 && m%10 <= 4 && (m%100 < 12 || m%100 > 14):
		return strconv.Itoa(m) + " минуты"
	default:
		return strconv.Itoa(m) + " минут"
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if u, ok := s.store.SessionUser(c.Value); ok {
			s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "logout", Result: "200"})
		}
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

// basePerOptions — варианты «сколько последних запусков на проект».
var basePerOptions = []int{3, 5, 10, 20}

// defaultPerProject — сколько запусков проекта показывать по умолчанию;
// меняется через SGATE_INDEX_PER.
func defaultPerProject() int {
	per := envInt("SGATE_INDEX_PER", 3)
	if per > 50 {
		per = 50
	}
	return per
}

// perOptions возвращает варианты выбора, включая настроенный по умолчанию.
func perOptions(def int) []int {
	out := append([]int(nil), basePerOptions...)
	found := false
	for _, v := range out {
		if v == def {
			found = true
		}
	}
	if !found {
		out = append(out, def)
	}
	sort.Ints(out)
	return out
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	projects := s.store.ProjectsFor(u)
	byID := map[string]Project{}
	for _, p := range projects {
		byID[p.ID] = p
	}

	// Фильтр по проекту: чужой id — 404, а не «пустой список»: иначе по
	// одному запросу можно перебирать существование проектов.
	selected := strings.TrimSpace(r.URL.Query().Get("project"))
	visible := projects
	if selected != "" {
		p, found := byID[selected]
		if !found {
			http.NotFound(w, r)
			return
		}
		visible = []Project{p}
	}

	def := defaultPerProject()
	opts := perOptions(def)
	per := def
	if v, err := strconv.Atoi(r.URL.Query().Get("per")); err == nil && v > 0 {
		for _, allowed := range opts {
			if v == allowed {
				per = v
				break
			}
		}
	}

	ids := make([]string, 0, len(visible))
	for _, p := range visible {
		ids = append(ids, p.ID)
	}
	list, err := s.store.ListRunsPerProject(ids, per)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sums := make([]summary, 0, len(list))
	for _, run := range list {
		sums = append(sums, summarize(run, byID))
	}
	var sca []SCAStats
	for _, p := range visible {
		if rep, ok := s.store.SCA(p.ID); ok {
			st := rep.Stats()
			st.ProjectID, st.Project = p.ID, p.Name
			sca = append(sca, st)
		}
	}
	s.render(w, r, "index", map[string]any{
		"Title": "Запуски SGATE", "User": u, "Runs": sums, "SCA": sca,
		"Projects": projects, "SelectedProject": selected, "Per": per,
		"PerOptions": opts,
		"IsAdmin":    u.Role == "admin",
	})
}

// handleRunExport отдаёт готовый отчёт по запуску: PDF для заказчика,
// Markdown для тикета, SARIF для интеграций. Доступ — как к самому запуску.
func (s *Server) handleRunExport(format string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
		name := project.ID + "-" + run.Meta.ID
		opt := report.Options{
			Title:        "Отчёт о статическом анализе",
			Customer:     project.Name,
			Confidential: true,
		}
		switch format {
		case "pdf":
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.pdf"`)
			if err := report.PDF(w, run, nil, opt); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case "md":
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.md"`)
			if err := report.Markdown(w, run, nil, opt); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		default: // sarif
			w.Header().Set("Content-Type", "application/sarif+json")
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.sarif"`)
			if err := sarif.Write(w, run.Findings, "SGATE"); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		}
	}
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
	s.render(w, r, "run", map[string]any{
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
	s.renderProjects(w, r, u, "", "")
}

func (s *Server) renderProjects(w http.ResponseWriter, r *http.Request, u User, newToken, message string) {
	s.render(w, r, "projects", map[string]any{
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
		s.renderProjects(w, r, u, "", err.Error())
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "project.create", Target: p.Name, Result: "ok"})
	s.renderProjects(w, r, u, token, "Проект создан: "+p.Name+". Токен показывается один раз.")
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	token, err := s.store.RotateToken(r.PathValue("id"))
	if err != nil {
		s.renderProjects(w, r, u, "", err.Error())
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "project.rotate", Target: r.PathValue("id"), Result: "ok"})
	s.renderProjects(w, r, u, token, "Токен обновлён; старый больше не принимает запуски.")
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	s.renderUsers(w, r, u, "")
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, u User, message string) {
	s.render(w, r, "users", map[string]any{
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
		s.renderUsers(w, r, u, err.Error())
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "user.create", Target: strings.ToLower(strings.TrimSpace(r.FormValue("email"))), Result: "ok"})
	s.renderUsers(w, r, u, "Пользователь создан.")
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
		// Лимит пользователей на проект — из тарифа.
		for _, pid := range r.Form["projects"] {
			proj, found := s.findProject(pid)
			if !found {
				continue
			}
			plan, _ := PlanFor(proj)
			count := s.store.ProjectUsers(pid)
			if containsProject(target.Projects, pid) {
				count--
			}
			if plan.Users > 0 && count+1 > plan.Users {
				s.renderUsers(w, r, u, fmt.Sprintf("Тариф «%s» допускает %d пользователей на проект %s.", plan.Name, plan.Users, proj.Name))
				return
			}
		}
		if err := s.store.SetUserProjects(target.ID, r.Form["projects"]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "user.projects", Target: target.Email, Result: "ok"})
	}
	s.render(w, r, "user", map[string]any{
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
	plan, _ := PlanFor(project)
	if plan.PriceMonth > 0 && !project.PaidUntil.After(time.Now()) {
		s.audit.Add(AuditEntry{Actor: project.ID, IP: clientIP(r), Action: "ingest.unpaid", Result: "402"})
		http.Error(w, "доступ проекта не оплачен: обратитесь к администратору кабинета", http.StatusPaymentRequired)
		return
	}
	if !s.takeIngest(project.ID, plan.RunsPerDay) {
		s.audit.Add(AuditEntry{Actor: project.ID, IP: clientIP(r), Action: "ingest.quota", Result: "429"})
		http.Error(w, "суточная квота запусков проекта исчерпана", http.StatusTooManyRequests)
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
	s.metrics.incIngest("run")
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
	plan, _ := PlanFor(project)
	if !plan.SCA {
		http.Error(w, "тариф проекта не включает анализ зависимостей", http.StatusForbidden)
		return
	}
	if plan.PriceMonth > 0 && !project.PaidUntil.After(time.Now()) {
		http.Error(w, "доступ проекта не оплачен", http.StatusPaymentRequired)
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
	s.metrics.incIngest("sca")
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
	plan, _ := PlanFor(project)
	if !plan.DAST {
		http.Error(w, "тариф проекта не включает динамический анализ", http.StatusForbidden)
		return
	}
	if plan.PriceMonth > 0 && !project.PaidUntil.After(time.Now()) {
		http.Error(w, "доступ проекта не оплачен", http.StatusPaymentRequired)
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
	s.metrics.incIngest("dast")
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
	plan, _ := PlanFor(*project)
	active := plan.PriceMonth == 0 || project.PaidUntil.After(time.Now())
	daysLeft := 0
	if project.PaidUntil.After(time.Now()) {
		daysLeft = int(time.Until(project.PaidUntil).Hours() / 24)
	}
	s.render(w, r, "project", map[string]any{
		"Title": project.Name, "User": u, "IsAdmin": u.Role == "admin",
		"Plan": plan, "PlanActive": active, "DaysLeft": daysLeft,
		"Project": project, "Runs": sums,
		"HasSCA": hasSCA, "SCA": sca, "SCAStats": scaStats, "SCARows": scaRows(sca),
		"HasDAST": hasDAST, "DAST": dastRep, "DASTStats": dastRep.Stats(),
		"WGTCoverage": dast.Checklist(dastRep.Findings, dastRep.Scanners),
		"Latest":      latest, "LatestFindings": latestFindings, "LatestMore": latestMore,
	})
}

// cabinetURL — внешний адрес кабинета для инструкций подключения.
func (s *Server) cabinetURL(r *http.Request) string {
	scheme := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else if strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost") {
			scheme = "http"
		} else {
			scheme = "https"
		}
	}
	return scheme + "://" + r.Host + s.base
}

// handleProjectConnect — инструкция «как подключить CI»: переменные,
// примеры шагов и готовые команды. Токен не показывается: его выдаёт
// администратор и только один раз при выпуске.
func (s *Server) handleProjectConnect(w http.ResponseWriter, r *http.Request) {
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
	s.render(w, r, "connect", map[string]any{
		"Title": project.Name + " · подключение", "User": u, "IsAdmin": u.Role == "admin",
		"Project": project, "CabinetURL": s.cabinetURL(r),
		"Integrations": Integrations(),
	})
}

// handleProjectReportPDF собирает один отчёт по проекту: SAST, SCA, DAST
// и покрытие WSTG. Клиенту нужен файл, а не три страницы.
func (s *Server) handleProjectReportPDF(w http.ResponseWriter, r *http.Request) {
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
	in := projectReportInput{Project: *project}
	if list, _ := s.store.ListRuns([]string{project.ID}, 1); len(list) > 0 {
		if full, err := s.store.GetRun(project.ID, list[0].Meta.ID); err == nil {
			in.Run = &full
		}
	}
	if sca, ok := s.store.SCA(project.ID); ok {
		in.SCA = &sca
	}
	if da, ok := s.store.DAST(project.ID); ok {
		in.DAST = &da
		in.Coverage = dast.Checklist(da.Findings, da.Scanners)
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+project.ID+`-report.pdf"`)
	if err := ProjectPDF(w, in); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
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

// handleAccount — страница смены пароля.
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	s.renderAccount(w, r, u, "", "")
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, u User, message, errText string) {
	s.render(w, r, "account", map[string]any{
		"Title": "Аккаунт", "User": u, "IsAdmin": u.Role == "admin",
		"Message": message, "Error": errText, "MinLen": MinPasswordLen,
		"TOTPEnabled": u.TOTPEnabled,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	current := r.FormValue("current")
	next := r.FormValue("new")
	confirm := r.FormValue("confirm")
	if next != confirm {
		s.renderAccount(w, r, u, "", "Новый пароль и подтверждение не совпадают.")
		return
	}
	var keep string
	if c, err := r.Cookie(sessionCookie); err == nil {
		keep = c.Value
	}
	if err := s.store.ChangePassword(u.ID, current, next, keep); err != nil {
		s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "password.change", Result: err.Error()})
		msg := err.Error()
		if errors.Is(err, ErrUnauthorized) {
			msg = "Текущий пароль неверен."
		}
		s.renderAccount(w, r, u, "", msg)
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "password.change", Result: "ok"})
	s.renderAccount(w, r, u, "Пароль изменён. Остальные сеансы завершены.", "")
}

// handle2FAStart готовит секрет и показывает otpauth-ссылку.
func (s *Server) handle2FAStart(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	secret := GenerateTOTPSecret()
	if err := s.store.StartTOTP(u.ID, secret); err != nil {
		s.renderAccount(w, r, u, "", "2FA уже включена.")
		return
	}
	s.render(w, r, "2fa_setup", map[string]any{
		"Title": "Включение 2FA", "User": u, "IsAdmin": u.Role == "admin",
		"Secret": secret,
		"URI":    otpauthURL("SGATE", u.Email, secret),
	})
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	codes, err := s.store.EnableTOTP(u.ID, r.FormValue("code"))
	if err != nil {
		current, _ := s.store.UserByID(u.ID)
		msg := "Неверный код. Проверьте время на телефоне и попробуйте снова."
		if errors.Is(err, ErrInvalid) {
			msg = err.Error()
		}
		s.render(w, r, "2fa_setup", map[string]any{
			"Title": "Включение 2FA", "User": u, "IsAdmin": u.Role == "admin",
			"Secret": current.TOTPSecret,
			"URI":    otpauthURL("SGATE", u.Email, current.TOTPSecret),
			"Error":  msg,
		})
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "2fa.enable", Result: "ok"})
	s.render(w, r, "2fa_recovery", map[string]any{
		"Title": "2FA включена", "User": u, "IsAdmin": u.Role == "admin", "Codes": codes,
	})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if err := s.store.DisableTOTP(u.ID, r.FormValue("password"), r.FormValue("code")); err != nil {
		s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "2fa.disable", Result: "401"})
		s.renderAccount(w, r, u, "", "2FA не выключена: неверный пароль или код.")
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "2fa.disable", Result: "ok"})
	s.renderAccount(w, r, u, "2FA выключена.", "")
}

// containsProject — есть ли проект в списке доступа пользователя.
func containsProject(list []string, id string) bool {
	for _, v := range list {
		if v == id {
			return true
		}
	}
	return false
}

// handleBilling — тарифы, оплата и журнал платежей.
func (s *Server) handleBilling(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	s.renderBilling(w, r, u, "")
}

func (s *Server) renderBilling(w http.ResponseWriter, r *http.Request, u User, message string) {
	type row struct {
		Project  Project
		Plan     Plan
		Users    int
		Active   bool
		DaysLeft int
	}
	rows := make([]row, 0)
	for _, p := range s.store.ListProjects() {
		plan, _ := PlanFor(p)
		active := plan.PriceMonth == 0 || p.PaidUntil.After(time.Now())
		days := 0
		if p.PaidUntil.After(time.Now()) {
			days = int(time.Until(p.PaidUntil).Hours() / 24)
		}
		rows = append(rows, row{Project: p, Plan: plan, Users: s.store.ProjectUsers(p.ID), Active: active, DaysLeft: days})
	}
	s.render(w, r, "billing", map[string]any{
		"Title": "Тарифы и оплата", "User": u, "IsAdmin": true,
		"Plans": Plans(), "Rows": rows, "Payments": s.store.Payments(""),
		"Message": message,
	})
}

func (s *Server) findProject(id string) (Project, bool) {
	for _, p := range s.store.ListProjects() {
		if p.ID == id {
			return p, true
		}
	}
	return Project{}, false
}

func (s *Server) handleSetPlan(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	project, found := s.findProject(r.PathValue("id"))
	if !found {
		http.NotFound(w, r)
		return
	}
	planID := r.FormValue("plan")
	if err := s.store.SetProjectPlan(project.ID, planID, project.PaidUntil); err != nil {
		s.renderBilling(w, r, u, err.Error())
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "project.plan", Target: project.Name, Result: planID})
	s.renderBilling(w, r, u, "Тариф проекта "+project.Name+" изменён на "+planID+".")
}

func (s *Server) handleAddPayment(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	project, found := s.findProject(r.PathValue("id"))
	if !found {
		http.NotFound(w, r)
		return
	}
	amount, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("amount")), 10, 64)
	months, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("months")))
	pay, err := s.store.AddPayment(project.ID, amount, months, r.FormValue("method"), r.FormValue("comment"), u.Email)
	if err != nil {
		s.renderBilling(w, r, u, err.Error())
		return
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: "billing.payment",
		Target: project.Name, Result: fmt.Sprintf("%d₽/%dмес", pay.Amount, pay.Months)})
	s.renderBilling(w, r, u, fmt.Sprintf("Платёж %d ₽ записан: %s оплачен на %d мес.", pay.Amount, project.Name, pay.Months))
}

// handleUserStatus выключает и включает доступ пользователя.
func (s *Server) handleUserStatus(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	target, found := s.store.UserByID(r.PathValue("id"))
	if !found {
		http.NotFound(w, r)
		return
	}
	disable := r.FormValue("status") == "disable"
	if target.ID == u.ID && disable {
		s.renderUsers(w, r, u, "Нельзя выключить самого себя.")
		return
	}
	if err := s.store.SetUserDisabled(target.ID, disable); err != nil {
		s.renderUsers(w, r, u, err.Error())
		return
	}
	action := "user.enable"
	if disable {
		action = "user.disable"
	}
	s.audit.Add(AuditEntry{Actor: u.Email, IP: clientIP(r), Action: action, Target: target.Email, Result: "ok"})
	msg := "Доступ открыт: " + target.Email
	if disable {
		msg = "Доступ закрыт: " + target.Email
	}
	s.renderUsers(w, r, u, msg)
}

// handleAudit — журнал действий для администратора.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	s.render(w, r, "audit", map[string]any{
		"Title": "Журнал действий", "User": u, "IsAdmin": true,
		"Entries": s.audit.Tail(200), "Path": s.audit.Path(),
	})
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
	s.render(w, r, "sca", map[string]any{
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

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data any) {
	if m, ok := data.(map[string]any); ok {
		if _, exists := m["CSRF"]; !exists {
			m["CSRF"] = s.csrfToken(w, r)
		}
	}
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
