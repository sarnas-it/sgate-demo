package cabinet

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// metrics — счётчики кабинета для Prometheus. Хранятся в памяти: при
// перезапуске обнуляются, история — в системе мониторинга.
type metrics struct {
	mu           sync.Mutex
	http         map[string]int
	loginFail    int
	loginBlocked int
	ingest       map[string]int
	started      time.Time
}

func newMetrics() *metrics {
	return &metrics{
		http:    map[string]int{},
		ingest:  map[string]int{},
		started: time.Now(),
	}
}

func (m *metrics) incHTTP(method string, code int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.http[method+"|"+strconv.Itoa(code)]++
}

func (m *metrics) incLoginFailed() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loginFail++
}

func (m *metrics) incLoginBlocked() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loginBlocked++
}

func (m *metrics) incIngest(kind string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ingest[kind]++
}

// write отдаёт формат Prometheus text/plain 0.0.4.
func (m *metrics) write(w http.ResponseWriter, counts storeCounts) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	m.mu.Lock()
	httpKeys := make([]string, 0, len(m.http))
	for k := range m.http {
		httpKeys = append(httpKeys, k)
	}
	sort.Strings(httpKeys)
	httpCounts := make(map[string]int, len(m.http))
	for _, k := range httpKeys {
		httpCounts[k] = m.http[k]
	}
	ingestKeys := make([]string, 0, len(m.ingest))
	for k := range m.ingest {
		ingestKeys = append(ingestKeys, k)
	}
	sort.Strings(ingestKeys)
	ingestCounts := make(map[string]int, len(m.ingest))
	for _, k := range ingestKeys {
		ingestCounts[k] = m.ingest[k]
	}
	loginFail, loginBlocked, started := m.loginFail, m.loginBlocked, m.started
	m.mu.Unlock()

	fmt.Fprintln(w, "# HELP sgate_http_requests_total Запросы кабинета по методу и коду ответа.")
	fmt.Fprintln(w, "# TYPE sgate_http_requests_total counter")
	for _, k := range httpKeys {
		method, code, _ := strings.Cut(k, "|")
		fmt.Fprintf(w, "sgate_http_requests_total{method=%q,code=%q} %d\n", method, code, httpCounts[k])
	}
	fmt.Fprintln(w, "# HELP sgate_login_failures_total Неудачные попытки входа.")
	fmt.Fprintln(w, "# TYPE sgate_login_failures_total counter")
	fmt.Fprintf(w, "sgate_login_failures_total %d\n", loginFail)
	fmt.Fprintln(w, "# HELP sgate_login_blocked_total Попытки входа, отклонённые лимитом.")
	fmt.Fprintln(w, "# TYPE sgate_login_blocked_total counter")
	fmt.Fprintf(w, "sgate_login_blocked_total %d\n", loginBlocked)
	fmt.Fprintln(w, "# HELP sgate_ingest_total Принятые отчёты по типу.")
	fmt.Fprintln(w, "# TYPE sgate_ingest_total counter")
	for _, k := range ingestKeys {
		fmt.Fprintf(w, "sgate_ingest_total{kind=%q} %d\n", k, ingestCounts[k])
	}
	fmt.Fprintln(w, "# HELP sgate_uptime_seconds Время работы процесса.")
	fmt.Fprintln(w, "# TYPE sgate_uptime_seconds gauge")
	fmt.Fprintf(w, "sgate_uptime_seconds %d\n", int(time.Since(started).Seconds()))
	fmt.Fprintln(w, "# HELP sgate_users Количество пользователей.")
	fmt.Fprintln(w, "# TYPE sgate_users gauge")
	fmt.Fprintf(w, "sgate_users %d\n", counts.Users)
	fmt.Fprintln(w, "# HELP sgate_projects Количество проектов.")
	fmt.Fprintln(w, "# TYPE sgate_projects gauge")
	fmt.Fprintf(w, "sgate_projects %d\n", counts.Projects)
	fmt.Fprintln(w, "# HELP sgate_runs Количество сохранённых запусков.")
	fmt.Fprintln(w, "# TYPE sgate_runs gauge")
	fmt.Fprintf(w, "sgate_runs %d\n", counts.Runs)
}

// statusRecorder запоминает код ответа для метрик и лога.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}
