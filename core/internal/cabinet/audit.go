package cabinet

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEntry — одно действие в кабинете: кто, откуда, что сделал.
type AuditEntry struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
	Result string    `json:"result,omitempty"`
}

// auditLog — дописываемый журнал в data/audit.log (JSONL). Отдельный файл,
// а не state.json: журнал не должен теряться при перезаписи состояния.
type auditLog struct {
	mu   sync.Mutex
	path string
}

// auditMaxBytes — после этого размера журнал уезжает в audit.log.1.
// Переменная, а не константа: тест проверяет ротацию на маленьком файле.
var auditMaxBytes int64 = 10 << 20

func newAuditLog(dir string) *auditLog {
	return &auditLog{path: filepath.Join(dir, "audit.log")}
}

// Add дописывает запись. Ошибка записи не роняет запрос: журнал важен, но
// отказ журнала не должен блокировать работу кабинета.
func (a *auditLog) Add(e AuditEntry) {
	if a == nil || a.path == "" {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if info, err := os.Stat(a.path); err == nil && info.Size() >= auditMaxBytes {
		// Один старый файл: журнал нужен для разбора, архив за неделю —
		// в бэкапе. Ротация без внешнего logrotate.
		_ = os.Remove(a.path + ".1")
		_ = os.Rename(a.path, a.path+".1")
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(raw, '\n'))
}

// Tail возвращает последние n записей (свежие — первыми).
func (a *auditLog) Tail(n int) []AuditEntry {
	if a == nil || n <= 0 {
		return nil
	}
	f, err := os.Open(a.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	ring := make([]AuditEntry, 0, n)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue
		}
		if len(ring) == n {
			copy(ring, ring[1:])
			ring[n-1] = e
			continue
		}
		ring = append(ring, e)
	}
	// свежие сверху
	for i, j := 0, len(ring)-1; i < j; i, j = i+1, j-1 {
		ring[i], ring[j] = ring[j], ring[i]
	}
	return ring
}

// Path — путь журнала (для документации и бэкапа).
func (a *auditLog) Path() string {
	if a == nil {
		return ""
	}
	return a.path
}
