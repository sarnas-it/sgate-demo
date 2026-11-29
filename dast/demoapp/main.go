// Command demoapp — намеренно уязвимый стенд для демонстрации DAST.
//
// Вариант выбирается случайно: при старте включаются 2–4 уязвимости из набора.
// Ключ (какие именно) пишется в файл DEMO_GROUND_TRUTH и сканеру не доступен:
// DAST получает только адрес и учётки, а совпадение проверяется после прогона.
//
// Каждая уязвимость помечена комментарием VULN-NN: по нему находка
// сопоставляется со строкой кода.
package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type user struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Project  int    `json:"project"`
}

type project struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Owner string `json:"owner"`
}

type task struct {
	ID      int    `json:"id"`
	Project int    `json:"project"`
	Title   string `json:"title"`
	Owner   string `json:"owner"`
}

// vulnIDs — полный набор демонстрируемых классов.
var vulnIDs = []string{"VULN-01", "VULN-02", "VULN-03", "VULN-04", "VULN-05", "VULN-07"}

var (
	mu    sync.Mutex
	users = map[string]user{
		"alice": {Name: "alice", Password: "alice-pass", Role: "user", Project: 1},
		"bob":   {Name: "bob", Password: "bob-pass", Role: "user", Project: 2},
		"admin": {Name: "admin", Password: "admin-pass", Role: "admin", Project: 0},
	}
	tokens   = map[string]user{}
	projects = []project{
		{ID: 1, Name: "Alpha", Owner: "alice"},
		{ID: 2, Name: "Beta", Owner: "bob"},
	}
	tasks = []task{
		{ID: 1, Project: 1, Title: "Alpha task", Owner: "alice"},
		{ID: 2, Project: 2, Title: "Beta task", Owner: "bob"},
	}

	// active — включённые в этом варианте уязвимости. Наружу (в ответы и
	// логи) не выводится: иначе сканер узнал бы ответ заранее.
	active      map[string]bool
	variantSeed int64
)

func main() {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":18090"
	}
	initVariant()

	fmt.Printf("demoapp: слушаю %s (вариант %d)\n", addr, variantSeed)
	if err := http.ListenAndServe(addr, newMux()); err != nil { // VULN-06: HTTP без TLS
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// initVariant выбирает набор уязвимостей: DEMO_VULNS (comma, all, none) или
// случайные 2–4 из набора; seed из DEMO_SEED или текущего времени. Ключ
// пишется в DEMO_GROUND_TRUTH (по умолчанию ground-truth.json).
func initVariant() {
	variantSeed = time.Now().UnixNano()
	if v := os.Getenv("DEMO_SEED"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			variantSeed = n
		}
	}
	rnd := rand.New(rand.NewSource(variantSeed))
	active = map[string]bool{}

	switch spec := strings.TrimSpace(os.Getenv("DEMO_VULNS")); spec {
	case "", "random":
		n := 2 + rnd.Intn(3) // 2..4
		perm := rnd.Perm(len(vulnIDs))
		for _, i := range perm[:n] {
			active[vulnIDs[i]] = true
		}
	case "all":
		for _, id := range vulnIDs {
			active[id] = true
		}
	case "none":
	default:
		for _, id := range strings.Split(spec, ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				active[id] = true
			}
		}
	}

	path := os.Getenv("DEMO_GROUND_TRUTH")
	if path == "" {
		path = "ground-truth.json"
	}
	truth := map[string]any{
		"seed":     variantSeed,
		"active":   activeIDs(),
		"users":    users,
		"projects": projects,
		"tasks":    tasks,
	}
	raw, _ := json.MarshalIndent(truth, "", "  ")
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "demoapp: ground truth:", err)
		os.Exit(1)
	}
}

func activeIDs() []string {
	out := make([]string, 0, len(active))
	for _, id := range vulnIDs {
		if active[id] {
			out = append(out, id)
		}
	}
	return out
}

func enabled(id string) bool { return active[id] }

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/login", login)
	// Контрольный обработчик: тот же ресурс, но с проверкой прав.
	mux.HandleFunc("/api/projects/safe/", projectSafe)
	mux.HandleFunc("/api/projects/", projectByID)
	mux.HandleFunc("/api/tasks/", taskByID)
	mux.HandleFunc("/api/admin/users", adminUsers)
	mux.HandleFunc("/api/debug/users", debugUsers)
	mux.HandleFunc("/hello", hello)
	mux.HandleFunc("/fetch", fetch)
	mux.HandleFunc("/files", files)
	return mux
}

func login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	u, ok := users[req.Username]
	if !ok || u.Password != req.Password {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	tok := "tok-" + u.Name
	mu.Lock()
	tokens[tok] = u
	mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]string{"token": tok, "name": u.Name, "role": u.Role})
}

func currentUser(r *http.Request) (user, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return user{}, false
	}
	mu.Lock()
	defer mu.Unlock()
	u, ok := tokens[strings.TrimPrefix(h, "Bearer ")]
	return u, ok
}

func projectByID(w http.ResponseWriter, r *http.Request) {
	u, ok := currentUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/projects/"))
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	for _, p := range projects {
		if p.ID != id {
			continue
		}
		// VULN-01 (IDOR): проект отдаётся по id без проверки владельца.
		// В безопасном варианте чужая запись даёт 403.
		if enabled("VULN-01") || p.Owner == u.Name || u.Role == "admin" {
			_ = json.NewEncoder(w).Encode(p)
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	http.NotFound(w, r)
}

// projectSafe — контрольный обработчик: проверка прав есть всегда.
func projectSafe(w http.ResponseWriter, r *http.Request) {
	u, ok := currentUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/projects/safe/"))
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	for _, p := range projects {
		if p.ID == id && (p.Owner == u.Name || u.Role == "admin") {
			_ = json.NewEncoder(w).Encode(p)
			return
		}
	}
	http.Error(w, "forbidden", http.StatusForbidden)
}

func taskByID(w http.ResponseWriter, r *http.Request) {
	u, ok := currentUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/tasks/"))
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	for _, t := range tasks {
		if t.ID != id {
			continue
		}
		// VULN-02 (IDOR): задача чужого проекта отдаётся любому
		// авторизованному пользователю.
		if enabled("VULN-02") || t.Owner == u.Name || u.Role == "admin" {
			_ = json.NewEncoder(w).Encode(t)
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	http.NotFound(w, r)
}

func adminUsers(w http.ResponseWriter, r *http.Request) {
	u, ok := currentUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Проверка есть всегда — контрольный сценарий для матрицы ролей.
	if u.Role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	_ = json.NewEncoder(w).Encode(users)
}

// debugUsers — служебная ручка, которую забыли закрыть: в уязвимом варианте
// отдаёт всех пользователей с паролями без авторизации.
func debugUsers(w http.ResponseWriter, r *http.Request) {
	if !enabled("VULN-07") { // VULN-07 (unprotected): ручка без проверки токена
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_ = json.NewEncoder(w).Encode(users)
}

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// VULN-03 (XSS): имя подставляется в HTML без экранирования.
	// В безопасном варианте — html.EscapeString.
	if !enabled("VULN-03") {
		name = html.EscapeString(name)
	}
	_, _ = fmt.Fprintf(w, "<html><body><h1>Привет, %s</h1></body></html>", name)
}

func fetch(w http.ResponseWriter, r *http.Request) {
	// VULN-04 (SSRF): сервер ходит по URL из параметра, включая внутренние
	// адреса. В безопасном варианте разрешён только внешний example.com.
	target := r.URL.Query().Get("url")
	if target == "" {
		http.Error(w, "url required", http.StatusBadRequest)
		return
	}
	if !enabled("VULN-04") && !strings.HasPrefix(target, "https://example.com/") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 64<<10))
}

func files(w http.ResponseWriter, r *http.Request) {
	// VULN-05 (path traversal): имя файла не нормализуется, «../» выходит
	// за пределы каталога data. В безопасном варианте — filepath.Base.
	name := r.URL.Query().Get("name")
	if !enabled("VULN-05") {
		name = filepath.Base(name)
	}
	data, err := os.ReadFile(filepath.Join("data", name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(data)
}
