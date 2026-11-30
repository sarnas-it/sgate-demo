// Package cabinet — SaaS-кабинет SGATE: пользователи, проекты, запуски.
//
// MVP хранит состояние (пользователи, проекты, сессии) в state.json, а
// запуски — в runs/<project>/<id>.json. Store — интерфейс на будущее
// (Postgres), HTTP-слой от хранилища не зависит.
package cabinet

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

// Ошибки хранилища.
var (
	ErrNotFound      = errors.New("не найдено")
	ErrUnauthorized  = errors.New("неверный логин или пароль")
	ErrAlreadyExists = errors.New("уже существует")
	ErrInvalid       = errors.New("некорректные данные")
)

// Project — репозиторий, токен которого принимает запуски.
type Project struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Repo      string    `json:"repo"`
	TokenHash string    `json:"token_hash"`
	CreatedAt time.Time `json:"created_at"`

	// Тариф и оплата: Plan — код из plans.go, PaidUntil — до какого числа
	// оплачен доступ. Пустой Plan = DefaultPlan.
	Plan      string    `json:"plan,omitempty"`
	PaidUntil time.Time `json:"paid_until,omitempty"`
}

// Payment — запись в журнале платежей (учёт, не интеграция с эквайрингом).
type Payment struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id"`
	Amount    int64     `json:"amount"` // рубли
	Months    int       `json:"months"`
	Method    string    `json:"method,omitempty"`
	Comment   string    `json:"comment,omitempty"`
	Actor     string    `json:"actor"`
	CreatedAt time.Time `json:"created_at"`
}

// User — пользователь кабинета: admin видит всё, viewer — только проекты
// из списка Projects.
type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"password_hash"`
	Role         string    `json:"role"`
	Projects     []string  `json:"projects,omitempty"`
	CreatedAt    time.Time `json:"created_at"`

	// TOTP: секрет нужен для проверки кодов и лежит в state.json (файл 0640);
	// recovery-коды хранятся хешами.
	TOTPSecret     string   `json:"totp_secret,omitempty"`
	TOTPEnabled    bool     `json:"totp_enabled,omitempty"`
	RecoveryHashes []string `json:"recovery_hashes,omitempty"`

	// Disabled — доступ закрыт: вход запрещён, сессии удалены.
	Disabled bool `json:"disabled,omitempty"`

	// Согласие на обработку ПДн: версия документа, когда и с какого IP
	// принято. Новая версия документа требует согласия заново.
	ConsentVersion string    `json:"consent_version,omitempty"`
	ConsentAt      time.Time `json:"consent_at,omitempty"`
	ConsentIP      string    `json:"consent_ip,omitempty"`
}

// Session — серверная сессия; в state.json лежит хеш токена.
type Session struct {
	UserID  string    `json:"user_id"`
	Expires time.Time `json:"expires"`
}

type state struct {
	// Version — версия формата state.json. Ноль означает файл без версии
	// (до 30.11.2026): он мигрируется на месте при открытии хранилища.
	Version  int                `json:"version"`
	Users    []User             `json:"users"`
	Projects []Project          `json:"projects"`
	Sessions map[string]Session `json:"sessions"`
	// Resets — одноразовые токены сброса пароля (в файле только хеши).
	Resets map[string]Reset `json:"resets,omitempty"`
	// Payments — журнал платежей: кто, когда, сколько, за сколько месяцев.
	Payments []Payment `json:"payments,omitempty"`
}

// Reset — токен сброса пароля: кто и до какого времени.
type Reset struct {
	UserID  string    `json:"user_id"`
	Expires time.Time `json:"expires"`
}

// StateVersion — текущая версия формата state.json.
const StateVersion = 1

// FileStore — файловое хранилище состояния и запусков.
type FileStore struct {
	dir      string
	mu       sync.Mutex
	st       state
	sessions time.Duration
}

var (
	idPattern    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	projectIDRe  = regexp.MustCompile(`^[a-f0-9]{8}$`)
	sessionLife  = 12 * time.Hour
	passwordCost = bcrypt.DefaultCost
)

// MinPasswordLen — минимальная длина пароля кабинета. 12 — нижняя граница
// для «промышленного» пароля: от перебора по словарю защищает длина.
const MinPasswordLen = 12

// ValidatePassword проверяет политику пароля.
func ValidatePassword(password string) error {
	if len([]rune(password)) < MinPasswordLen {
		return fmt.Errorf("%w: пароль короче %d символов", ErrInvalid, MinPasswordLen)
	}
	// bcrypt принимает не больше 72 байт и молча обрезает — это опасно.
	if len(password) > 72 {
		return fmt.Errorf("%w: пароль длиннее 72 байт", ErrInvalid)
	}
	return nil
}

// NewFileStore открывает (или создаёт) хранилище.
func NewFileStore(dir string) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("каталог хранилища не задан")
	}
	if err := os.MkdirAll(filepath.Join(dir, "runs"), 0o750); err != nil {
		return nil, fmt.Errorf("хранилище: %w", err)
	}
	s := &FileStore{dir: dir, sessions: sessionLife}
	s.st = state{Version: StateVersion, Sessions: map[string]Session{}, Resets: map[string]Reset{}}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err == nil {
		var loaded state
		if err := json.Unmarshal(raw, &loaded); err != nil {
			return nil, fmt.Errorf("state.json: %w", err)
		}
		s.st = loaded
		if s.st.Sessions == nil {
			s.st.Sessions = map[string]Session{}
		}
		if s.st.Resets == nil {
			s.st.Resets = map[string]Reset{}
		}
		switch {
		case s.st.Version > StateVersion:
			// Откат на старую версию кабинета не должен молча съесть новые
			// поля: лучше не стартовать, чем потерять данные.
			return nil, fmt.Errorf("state.json версии %d новее кабинета (%d)", s.st.Version, StateVersion)
		case s.st.Version < StateVersion:
			s.st.Version = StateVersion
			if err := s.persistLocked(); err != nil {
				return nil, fmt.Errorf("миграция state.json: %w", err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

func (s *FileStore) persistLocked() error {
	raw, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, "state.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// BootstrapAdmin создаёт первого администратора, если пользователей нет.
// Пароль задаётся только при первом запуске.
func (s *FileStore) BootstrapAdmin(email, password string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.st.Users) > 0 {
		return User{}, nil
	}
	if strings.TrimSpace(email) == "" {
		return User{}, fmt.Errorf("cabinet: нужен CABINET_ADMIN_EMAIL")
	}
	if err := ValidatePassword(password); err != nil {
		return User{}, fmt.Errorf("cabinet: CABINET_ADMIN_PASSWORD: %w", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), passwordCost)
	if err != nil {
		return User{}, err
	}
	u := User{
		ID:           randomHex(8),
		Email:        strings.ToLower(strings.TrimSpace(email)),
		PasswordHash: string(hash),
		Role:         "admin",
		CreatedAt:    time.Now().UTC(),
	}
	s.st.Users = append(s.st.Users, u)
	if err := s.persistLocked(); err != nil {
		return User{}, err
	}
	return u, nil
}

// Authenticate проверяет логин и пароль.
func (s *FileStore) Authenticate(email, password string) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.st.Users {
		if u.Email != email {
			continue
		}
		if u.Disabled {
			return User{}, ErrUnauthorized
		}
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
			return User{}, ErrUnauthorized
		}
		return u, nil
	}
	return User{}, ErrUnauthorized
}

// CreateSession выдаёт токен сессии (в state.json — только хеш).
func (s *FileStore) CreateSession(userID string) (string, error) {
	token := randomToken(32)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Sessions[sha256Hex(token)] = Session{UserID: userID, Expires: time.Now().Add(s.sessions)}
	if err := s.persistLocked(); err != nil {
		return "", err
	}
	return token, nil
}

// ChangePassword меняет пароль, проверив текущий. Все прочие сессии
// пользователя становятся недействительными: смена пароля должна выкидывать
// того, кто мог успеть войти со старым.
func (s *FileStore) ChangePassword(userID, current, next, keepSession string) error {
	if err := ValidatePassword(next); err != nil {
		return err
	}
	if current == next {
		return fmt.Errorf("%w: новый пароль совпадает с текущим", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Users {
		if s.st.Users[i].ID != userID {
			continue
		}
		if bcrypt.CompareHashAndPassword([]byte(s.st.Users[i].PasswordHash), []byte(current)) != nil {
			return ErrUnauthorized
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(next), passwordCost)
		if err != nil {
			return err
		}
		s.st.Users[i].PasswordHash = string(hash)
		keep := sha256Hex(keepSession)
		for key, sess := range s.st.Sessions {
			if sess.UserID == userID && key != keep {
				delete(s.st.Sessions, key)
			}
		}
		return s.persistLocked()
	}
	return ErrNotFound
}

// storeCounts — сводка для метрик.
type storeCounts struct {
	Users    int
	Projects int
	Runs     int
}

// Counts считает пользователей, проекты и запуски. Файлы запусков
// подсчитываются по каталогам: отдельного индекса нет, объём — сотни.
func (s *FileStore) Counts() storeCounts {
	s.mu.Lock()
	c := storeCounts{Users: len(s.st.Users), Projects: len(s.st.Projects)}
	s.mu.Unlock()
	entries, err := os.ReadDir(filepath.Join(s.dir, "runs"))
	if err != nil {
		return c
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(s.dir, "runs", e.Name()))
		if err != nil {
			continue
		}
		for _, f := range files {
			if !f.IsDir() && strings.HasSuffix(f.Name(), ".json") {
				c.Runs++
			}
		}
	}
	return c
}

// Dir — каталог данных (для журнала и бэкапа).
func (s *FileStore) Dir() string { return s.dir }

// SessionUser возвращает пользователя по токену сессии.
func (s *FileStore) SessionUser(token string) (User, bool) {
	if token == "" {
		return User{}, false
	}
	key := sha256Hex(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.st.Sessions[key]
	if !ok || time.Now().After(sess.Expires) {
		if ok {
			delete(s.st.Sessions, key)
			_ = s.persistLocked()
		}
		return User{}, false
	}
	for _, u := range s.st.Users {
		if u.ID == sess.UserID {
			return u, true
		}
	}
	return User{}, false
}

// DeleteSession завершает сессию.
func (s *FileStore) DeleteSession(token string) {
	key := sha256Hex(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Sessions, key)
	_ = s.persistLocked()
}

// ListProjects возвращает все проекты (для администратора).
func (s *FileStore) ListProjects() []Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Project, len(s.st.Projects))
	copy(out, s.st.Projects)
	return out
}

// ProjectsFor возвращает проекты, доступные пользователю.
func (s *FileStore) ProjectsFor(u User) []Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u.Role == "admin" {
		out := make([]Project, len(s.st.Projects))
		copy(out, s.st.Projects)
		return out
	}
	want := map[string]bool{}
	for _, id := range u.Projects {
		want[id] = true
	}
	var out []Project
	for _, p := range s.st.Projects {
		if want[p.ID] {
			out = append(out, p)
		}
	}
	return out
}

// CreateProject создаёт проект и возвращает одноразовый токен приёма.
func (s *FileStore) CreateProject(name, repo string) (Project, string, error) {
	name = strings.TrimSpace(name)
	repo = strings.TrimSpace(repo)
	if name == "" || repo == "" {
		return Project{}, "", fmt.Errorf("%w: нужны name и repo", ErrInvalid)
	}
	token := "sgate_" + randomToken(24)
	p := Project{ID: randomHex(4), Name: name, Repo: repo, TokenHash: sha256Hex(token), CreatedAt: time.Now().UTC()}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, old := range s.st.Projects {
		if old.Repo == repo {
			return Project{}, "", fmt.Errorf("%w: проект с repo %s уже есть", ErrAlreadyExists, repo)
		}
	}
	s.st.Projects = append(s.st.Projects, p)
	if err := os.MkdirAll(filepath.Join(s.dir, "runs", p.ID), 0o750); err != nil {
		return Project{}, "", err
	}
	if err := s.persistLocked(); err != nil {
		return Project{}, "", err
	}
	return p, token, nil
}

// RotateToken выдаёт новый токен проекта, старый перестаёт работать.
func (s *FileStore) RotateToken(projectID string) (string, error) {
	token := "sgate_" + randomToken(24)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Projects {
		if s.st.Projects[i].ID == projectID {
			s.st.Projects[i].TokenHash = sha256Hex(token)
			if err := s.persistLocked(); err != nil {
				return "", err
			}
			return token, nil
		}
	}
	return "", ErrNotFound
}

// ProjectByToken находит проект по токену приёма (сравнение хешей).
func (s *FileStore) ProjectByToken(token string) (Project, bool) {
	if !strings.HasPrefix(token, "sgate_") {
		return Project{}, false
	}
	got := sha256Hex(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.st.Projects {
		if subtle.ConstantTimeCompare([]byte(p.TokenHash), []byte(got)) == 1 {
			return p, true
		}
	}
	return Project{}, false
}

// ListUsers — пользователи без хешей паролей.
func (s *FileStore) ListUsers() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]User, 0, len(s.st.Users))
	for _, u := range s.st.Users {
		u.PasswordHash = ""
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

// CreateUser создаёт пользователя (только администратор).
func (s *FileStore) CreateUser(email, password, role string, projects []string) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	role = strings.TrimSpace(role)
	if !strings.Contains(email, "@") {
		return User{}, fmt.Errorf("%w: нужен корректный email", ErrInvalid)
	}
	if err := ValidatePassword(password); err != nil {
		return User{}, err
	}
	if role != "admin" && role != "viewer" {
		return User{}, fmt.Errorf("%w: роль admin или viewer", ErrInvalid)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), passwordCost)
	if err != nil {
		return User{}, err
	}
	u := User{ID: randomHex(8), Email: email, PasswordHash: string(hash), Role: role,
		Projects: projects, CreatedAt: time.Now().UTC()}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, old := range s.st.Users {
		if old.Email == email {
			return User{}, fmt.Errorf("%w: %s", ErrAlreadyExists, email)
		}
	}
	s.st.Users = append(s.st.Users, u)
	if err := s.persistLocked(); err != nil {
		return User{}, err
	}
	u.PasswordHash = ""
	return u, nil
}

// SetUserProjects меняет набор проектов viewer'а.
func (s *FileStore) SetUserProjects(userID string, projects []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Users {
		if s.st.Users[i].ID == userID {
			s.st.Users[i].Projects = projects
			return s.persistLocked()
		}
	}
	return ErrNotFound
}

// ProjectByID находит проект по id.
func (s *FileStore) ProjectByID(id string) (Project, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.st.Projects {
		if p.ID == id {
			return p, true
		}
	}
	return Project{}, false
}

// SaveRun сохраняет запуск в проект.
func (s *FileStore) SaveRun(projectID string, r runs.Run) (runs.Run, error) {
	if !projectIDRe.MatchString(projectID) {
		return runs.Run{}, fmt.Errorf("%w: проект", ErrInvalid)
	}
	if r.Meta.ID == "" {
		r.Meta.ID = runs.NewID(time.Now())
	}
	if !idPattern.MatchString(r.Meta.ID) {
		return runs.Run{}, fmt.Errorf("%w: id запуска", ErrInvalid)
	}
	if r.Meta.Started.IsZero() {
		r.Meta.Started = time.Now().UTC()
	}
	if r.Findings == nil {
		r.Findings = []sarif.Finding{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Meta.Project = projectID
	if repo, ok := s.repoLocked(projectID); ok {
		r.Meta.Repo = repo
	}
	r.Meta.Config = filepath.Base(r.Meta.Config)
	dir := filepath.Join(s.dir, "runs", projectID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return runs.Run{}, err
	}
	path := filepath.Join(dir, r.Meta.ID+".json")
	tmp := path + ".tmp"
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return runs.Run{}, err
	}
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o640); err != nil {
		return runs.Run{}, err
	}
	return r, os.Rename(tmp, path)
}

// ListRuns собирает запуски перечисленных проектов, свежие первыми.
func (s *FileStore) ListRuns(projectIDs []string, limit int) ([]runs.Run, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	out := s.runsOfProjects(projectIDs)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ListRunsPerProject возвращает до perProject последних запусков каждого
// проекта. Глобальный лимит здесь не годится: при многих проектах он
// обрезал бы историю одних проектов целиком.
func (s *FileStore) ListRunsPerProject(projectIDs []string, perProject int) ([]runs.Run, error) {
	if perProject <= 0 {
		perProject = 3
	}
	if perProject > 100 {
		perProject = 100
	}
	var out []runs.Run
	for _, pid := range projectIDs {
		one := s.runsOfProject(pid)
		if len(one) > perProject {
			one = one[:perProject]
		}
		out = append(out, one...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta.Started.After(out[j].Meta.Started) })
	return out, nil
}

func (s *FileStore) runsOfProjects(projectIDs []string) []runs.Run {
	var out []runs.Run
	for _, pid := range projectIDs {
		out = append(out, s.runsOfProject(pid)...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta.Started.After(out[j].Meta.Started) })
	return out
}

// runsOfProject читает все запуски одного проекта, свежие первыми.
func (s *FileStore) runsOfProject(pid string) []runs.Run {
	if !projectIDRe.MatchString(pid) {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, "runs", pid))
	if err != nil {
		return nil
	}
	var out []runs.Run
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		r, err := s.getRunFile(pid, strings.TrimSuffix(e.Name(), ".json"))
		if err == nil {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta.Started.After(out[j].Meta.Started) })
	return out
}

// GetRun читает запуск проекта.
func (s *FileStore) GetRun(projectID, id string) (runs.Run, error) {
	if !projectIDRe.MatchString(projectID) || !idPattern.MatchString(id) {
		return runs.Run{}, ErrNotFound
	}
	return s.getRunFile(projectID, id)
}

func (s *FileStore) getRunFile(projectID, id string) (runs.Run, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, "runs", projectID, id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return runs.Run{}, ErrNotFound
	}
	if err != nil {
		return runs.Run{}, err
	}
	var r runs.Run
	if err := json.Unmarshal(raw, &r); err != nil {
		return runs.Run{}, err
	}
	// Старые запуски могли сохранить локальный путь и полный путь конфига:
	// в кабинете показываем проект и имя файла, а не машину разработчика.
	r.Meta.Project = projectID
	if repo, ok := s.repo(projectID); ok {
		r.Meta.Repo = repo
	}
	r.Meta.Config = filepath.Base(r.Meta.Config)
	return r, nil
}

func (s *FileStore) repoLocked(projectID string) (string, bool) {
	for _, p := range s.st.Projects {
		if p.ID == projectID {
			return p.Repo, true
		}
	}
	return "", false
}

func (s *FileStore) repo(projectID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.repoLocked(projectID)
}

// FindRunWithProject ищет запуск и проект, к которому он относится.
func (s *FileStore) FindRunWithProject(u User, id string) (runs.Run, Project, error) {
	for _, p := range s.ProjectsFor(u) {
		if r, err := s.GetRun(p.ID, id); err == nil {
			return r, p, nil
		}
	}
	return runs.Run{}, Project{}, ErrNotFound
}

// FindRun ищет запуск по id среди доступных пользователю проектов.
func (s *FileStore) FindRun(u User, id string) (runs.Run, error) {
	for _, p := range s.ProjectsFor(u) {
		if r, err := s.GetRun(p.ID, id); err == nil {
			return r, nil
		}
	}
	return runs.Run{}, ErrNotFound
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func randomToken(n int) string {
	return randomHex(n)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// SaveSCA сохраняет последний отчёт Deps по проекту (перезаписывает прежний).
func (s *FileStore) SaveSCA(projectID string, raw []byte) (SCAReport, error) {
	if !projectIDRe.MatchString(projectID) {
		return SCAReport{}, fmt.Errorf("%w: проект", ErrInvalid)
	}
	var rep SCAReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return SCAReport{}, fmt.Errorf("отчёт Deps: %w", err)
	}
	rep.Project = projectID
	rep.Updated = time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.repoLocked(projectID); !ok {
		return SCAReport{}, ErrNotFound
	}
	dir := filepath.Join(s.dir, "sca")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return SCAReport{}, err
	}
	out, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return SCAReport{}, err
	}
	path := filepath.Join(dir, projectID+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o640); err != nil {
		return SCAReport{}, err
	}
	return rep, os.Rename(tmp, path)
}

// SCA читает последний отчёт Deps по проекту.
func (s *FileStore) SCA(projectID string) (SCAReport, bool) {
	if !projectIDRe.MatchString(projectID) {
		return SCAReport{}, false
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "sca", projectID+".json"))
	if err != nil {
		return SCAReport{}, false
	}
	var rep SCAReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return SCAReport{}, false
	}
	return rep, true
}

// SaveDAST сохраняет последний DAST-отчёт проекта.
func (s *FileStore) SaveDAST(projectID string, raw []byte) (DASTReport, error) {
	if !projectIDRe.MatchString(projectID) {
		return DASTReport{}, fmt.Errorf("%w: проект", ErrInvalid)
	}
	rep, err := ParseDAST(raw)
	if err != nil {
		return DASTReport{}, fmt.Errorf("DAST-отчёт: %w", err)
	}
	rep.Project = projectID
	rep.Updated = time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.repoLocked(projectID); !ok {
		return DASTReport{}, ErrNotFound
	}
	path := filepath.Join(s.dir, "dast", projectID+".json")
	var prev DASTReport
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &prev)
	}
	// Merge и для первого отчёта: он проставляет свежесть по сканерам.
	rep = MergeDAST(prev, rep)
	dir := filepath.Join(s.dir, "dast")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return DASTReport{}, err
	}
	out, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return DASTReport{}, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o640); err != nil {
		return DASTReport{}, err
	}
	return rep, os.Rename(tmp, path)
}

// DAST читает последний DAST-отчёт проекта.
func (s *FileStore) DAST(projectID string) (DASTReport, bool) {
	if !projectIDRe.MatchString(projectID) {
		return DASTReport{}, false
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "dast", projectID+".json"))
	if err != nil {
		return DASTReport{}, false
	}
	var rep DASTReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return DASTReport{}, false
	}
	return rep, true
}

// CleanupRetention удаляет запуски старше maxAge и оставляет не больше
// maxPerProject свежих на проект. Нулевые значения отключают правило.
// Возвращает число удалённых запусков.
func (s *FileStore) CleanupRetention(maxAge time.Duration, maxPerProject int) (int, error) {
	removed := 0
	for _, p := range s.ListProjects() {
		n, _ := s.CleanupProjectRetention(p.ID, maxAge, maxPerProject)
		removed += n
	}
	return removed, nil
}

// CleanupProjectRetention удаляет старые и лишние запуски одного проекта.
func (s *FileStore) CleanupProjectRetention(projectID string, maxAge time.Duration, maxPerProject int) (int, error) {
	if s.dir == "" || !projectIDRe.MatchString(projectID) {
		return 0, nil
	}
	cutoff := time.Time{}
	if maxAge > 0 {
		cutoff = time.Now().UTC().Add(-maxAge)
	}
	dir := filepath.Join(s.dir, "runs", projectID)
	files, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	type item struct {
		name  string
		start time.Time
	}
	items := make([]item, 0, len(files))
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		r, err := s.getRunFile(projectID, strings.TrimSuffix(f.Name(), ".json"))
		if err != nil {
			// Битый файл не трогаем: это повод разобраться, а не молча
			// удалить данные.
			continue
		}
		items = append(items, item{name: f.Name(), start: r.Meta.Started})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].start.After(items[j].start) })
	removed := 0
	for i, it := range items {
		old := !cutoff.IsZero() && it.start.Before(cutoff)
		excess := maxPerProject > 0 && i >= maxPerProject
		if !old && !excess {
			continue
		}
		if err := os.Remove(filepath.Join(dir, it.name)); err == nil {
			removed++
		}
	}
	return removed, nil
}

// CreatePasswordReset выпускает одноразовый токен сброса пароля.
// Ссылку с токеном администратор передаёт пользователю сам: почтовой
// рассылки у кабинета нет, а «показать один раз» — честнее письма.
func (s *FileStore) CreatePasswordReset(userID string, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for _, u := range s.st.Users {
		if u.ID == userID {
			found = true
			break
		}
	}
	if !found {
		return "", time.Time{}, ErrNotFound
	}
	// Старые токены пользователя больше не действуют: активна последняя
	// ссылка, чтобы забытый черновик не остался рабочим.
	for key, r := range s.st.Resets {
		if r.UserID == userID {
			delete(s.st.Resets, key)
		}
	}
	token := randomToken(32)
	expires := time.Now().UTC().Add(ttl)
	s.st.Resets[sha256Hex(token)] = Reset{UserID: userID, Expires: expires}
	if err := s.persistLocked(); err != nil {
		return "", time.Time{}, err
	}
	return token, expires, nil
}

// ConsumePasswordReset меняет пароль по токену и удаляет токен.
func (s *FileStore) ConsumePasswordReset(token, next string) (User, error) {
	if err := ValidatePassword(next); err != nil {
		return User{}, err
	}
	key := sha256Hex(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.st.Resets[key]
	if !ok {
		return User{}, ErrNotFound
	}
	if time.Now().After(r.Expires) {
		delete(s.st.Resets, key)
		_ = s.persistLocked()
		return User{}, ErrNotFound
	}
	for i := range s.st.Users {
		if s.st.Users[i].ID != r.UserID {
			continue
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(next), passwordCost)
		if err != nil {
			return User{}, err
		}
		s.st.Users[i].PasswordHash = string(hash)
		delete(s.st.Resets, key)
		// Сброс пароля завершает все сеансы: старый доступ больше не нужен.
		for sessKey, sess := range s.st.Sessions {
			if sess.UserID == r.UserID {
				delete(s.st.Sessions, sessKey)
			}
		}
		if err := s.persistLocked(); err != nil {
			return User{}, err
		}
		u := s.st.Users[i]
		u.PasswordHash = ""
		return u, nil
	}
	return User{}, ErrNotFound
}

// ResetValid проверяет, что ссылка ещё действительна (для страницы формы).
func (s *FileStore) ResetValid(token string) bool {
	key := sha256Hex(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.st.Resets[key]
	if !ok || time.Now().After(r.Expires) {
		return false
	}
	return true
}

// UserByID возвращает пользователя без хеша пароля.
func (s *FileStore) UserByID(id string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.st.Users {
		if u.ID == id {
			u.PasswordHash = ""
			return u, true
		}
	}
	return User{}, false
}

// StartTOTP сохраняет новый секрет, не включая второй фактор: включение
// подтверждается кодом, чтобы не запереть себя с неверно введённым ключом.
func (s *FileStore) StartTOTP(userID, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Users {
		if s.st.Users[i].ID != userID {
			continue
		}
		if s.st.Users[i].TOTPEnabled {
			return fmt.Errorf("%w: 2FA уже включена", ErrInvalid)
		}
		s.st.Users[i].TOTPSecret = secret
		s.st.Users[i].RecoveryHashes = nil
		return s.persistLocked()
	}
	return ErrNotFound
}

// EnableTOTP проверяет первый код и выдаёт recovery-коды (показываются один
// раз, в state.json — только хеши).
func (s *FileStore) EnableTOTP(userID, code string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Users {
		u := &s.st.Users[i]
		if u.ID != userID {
			continue
		}
		if u.TOTPSecret == "" {
			return nil, fmt.Errorf("%w: 2FA не начата", ErrInvalid)
		}
		if u.TOTPEnabled {
			return nil, fmt.Errorf("%w: 2FA уже включена", ErrInvalid)
		}
		if !VerifyTOTP(u.TOTPSecret, code, time.Now()) {
			return nil, ErrUnauthorized
		}
		codes := make([]string, 0, 8)
		u.RecoveryHashes = make([]string, 0, 8)
		for i := 0; i < 8; i++ {
			raw := randomHex(5) // 10 hex-символов
			codes = append(codes, raw)
			u.RecoveryHashes = append(u.RecoveryHashes, sha256Hex(raw))
		}
		u.TOTPEnabled = true
		if err := s.persistLocked(); err != nil {
			return nil, err
		}
		return codes, nil
	}
	return nil, ErrNotFound
}

// CheckTOTP проверяет код TOTP или одноразовый recovery-код.
func (s *FileStore) CheckTOTP(userID, code string) (bool, error) {
	code = strings.TrimSpace(code)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Users {
		u := &s.st.Users[i]
		if u.ID != userID {
			continue
		}
		if !u.TOTPEnabled {
			return false, fmt.Errorf("%w: 2FA не включена", ErrInvalid)
		}
		if VerifyTOTP(u.TOTPSecret, code, time.Now()) {
			return true, nil
		}
		hash := sha256Hex(strings.ToLower(code))
		for j, h := range u.RecoveryHashes {
			if h == hash {
				u.RecoveryHashes = append(u.RecoveryHashes[:j], u.RecoveryHashes[j+1:]...)
				return true, s.persistLocked()
			}
		}
		return false, nil
	}
	return false, ErrNotFound
}

// DisableTOTP выключает второй фактор после проверки пароля и кода.
func (s *FileStore) DisableTOTP(userID, password, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Users {
		u := &s.st.Users[i]
		if u.ID != userID {
			continue
		}
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
			return ErrUnauthorized
		}
		ok := false
		if u.TOTPEnabled && VerifyTOTP(u.TOTPSecret, code, time.Now()) {
			ok = true
		}
		if !ok {
			hash := sha256Hex(strings.ToLower(strings.TrimSpace(code)))
			for j, h := range u.RecoveryHashes {
				if h == hash {
					u.RecoveryHashes = append(u.RecoveryHashes[:j], u.RecoveryHashes[j+1:]...)
					ok = true
					break
				}
			}
		}
		if !ok {
			return ErrUnauthorized
		}
		u.TOTPEnabled = false
		u.TOTPSecret = ""
		u.RecoveryHashes = nil
		return s.persistLocked()
	}
	return ErrNotFound
}

// AcceptConsent фиксирует согласие на обработку ПДн: версию документа,
// время и адрес. Согласие должно быть доказуемым.
func (s *FileStore) AcceptConsent(userID, version, ip string) error {
	if strings.TrimSpace(version) == "" {
		return fmt.Errorf("%w: версия согласия", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Users {
		if s.st.Users[i].ID != userID {
			continue
		}
		s.st.Users[i].ConsentVersion = version
		s.st.Users[i].ConsentAt = time.Now().UTC()
		s.st.Users[i].ConsentIP = ip
		return s.persistLocked()
	}
	return ErrNotFound
}

// SetProjectPlan меняет тариф проекта и срок оплаты.
func (s *FileStore) SetProjectPlan(projectID, planID string, paidUntil time.Time) error {
	if _, ok := LookupPlan(planID); !ok {
		return fmt.Errorf("%w: тариф %q", ErrInvalid, planID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Projects {
		if s.st.Projects[i].ID != projectID {
			continue
		}
		s.st.Projects[i].Plan = planID
		s.st.Projects[i].PaidUntil = paidUntil.UTC()
		return s.persistLocked()
	}
	return ErrNotFound
}

// AddPayment записывает платёж и продлевает оплату проекта на months
// месяцев от текущей даты оплаты (или от сегодня, если она истекла).
func (s *FileStore) AddPayment(projectID string, amount int64, months int, method, comment, actor string) (Payment, error) {
	if amount <= 0 || months <= 0 {
		return Payment{}, fmt.Errorf("%w: сумма и период должны быть положительными", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Projects {
		if s.st.Projects[i].ID != projectID {
			continue
		}
		p := &s.st.Projects[i]
		base := p.PaidUntil
		if base.Before(time.Now()) {
			base = time.Now()
		}
		p.PaidUntil = base.AddDate(0, months, 0)
		pay := Payment{
			ID: randomHex(8), ProjectID: projectID, Amount: amount, Months: months,
			Method: method, Comment: comment, Actor: actor, CreatedAt: time.Now().UTC(),
		}
		s.st.Payments = append(s.st.Payments, pay)
		if err := s.persistLocked(); err != nil {
			return Payment{}, err
		}
		return pay, nil
	}
	return Payment{}, ErrNotFound
}

// Payments возвращает платежи проекта (свежие первыми) или все при пустом id.
func (s *FileStore) Payments(projectID string) []Payment {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Payment, 0, len(s.st.Payments))
	for _, p := range s.st.Payments {
		if projectID == "" || p.ProjectID == projectID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// ProjectUsers — сколько пользователей имеют доступ к проекту.
func (s *FileStore) ProjectUsers(projectID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, u := range s.st.Users {
		for _, id := range u.Projects {
			if id == projectID {
				n++
				break
			}
		}
	}
	return n
}

// SetUserDisabled закрывает или открывает доступ. При закрытии сессии
// пользователя удаляются: выключение должно действовать сразу.
func (s *FileStore) SetUserDisabled(userID string, disabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Users {
		if s.st.Users[i].ID != userID {
			continue
		}
		s.st.Users[i].Disabled = disabled
		if disabled {
			for key, sess := range s.st.Sessions {
				if sess.UserID == userID {
					delete(s.st.Sessions, key)
				}
			}
		}
		return s.persistLocked()
	}
	return ErrNotFound
}
