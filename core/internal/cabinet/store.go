// Package cabinet — SaaS-кабинет SGATE: приём запусков и просмотр результатов.
//
// MVP хранит запуски файлами (runs/<id>.json) без внешней БД: данных пилота
// немного, а сервис остаётся одним бинарником. Store — интерфейс, чтобы
// позже заменить файлы на Postgres, не трогая HTTP-слой.
package cabinet

import (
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

	"code.sarnas.ru/sgate/internal/runs"
	"code.sarnas.ru/sgate/internal/sarif"
)

// ErrNotFound — запуск не найден.
var ErrNotFound = errors.New("запуск не найден")

// Store — хранилище запусков.
type Store interface {
	Save(r runs.Run) (runs.Run, error)
	List(limit int) ([]runs.Run, error)
	Get(id string) (runs.Run, error)
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// FileStore хранит каждый запуск отдельным JSON-файлом.
type FileStore struct {
	dir string
	mu  sync.RWMutex
}

// NewFileStore создаёт хранилище в каталоге dir.
func NewFileStore(dir string) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("каталог хранилища не задан")
	}
	if err := os.MkdirAll(filepath.Join(dir, "runs"), 0o750); err != nil {
		return nil, fmt.Errorf("хранилище: %w", err)
	}
	return &FileStore{dir: dir}, nil
}

// Save записывает запуск; повторная отправка с тем же id перезаписывает его
// (идемпотентность важна для ретраев CI).
func (s *FileStore) Save(r runs.Run) (runs.Run, error) {
	if r.Meta.ID == "" {
		r.Meta.ID = runs.NewID(time.Now())
	}
	if !idPattern.MatchString(r.Meta.ID) {
		return runs.Run{}, fmt.Errorf("недопустимый id запуска")
	}
	if r.Meta.Started.IsZero() {
		r.Meta.Started = time.Now().UTC()
	}
	if r.Findings == nil {
		r.Findings = []sarif.Finding{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "runs", r.Meta.ID+".json")
	tmp := path + ".tmp"
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return runs.Run{}, fmt.Errorf("сериализация: %w", err)
	}
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o640); err != nil {
		return runs.Run{}, fmt.Errorf("запись: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return runs.Run{}, fmt.Errorf("переименование: %w", err)
	}
	return r, nil
}

// List возвращает запуски от новых к старым.
func (s *FileStore) List(limit int) ([]runs.Run, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	entries, err := os.ReadDir(filepath.Join(s.dir, "runs"))
	if err != nil {
		return nil, fmt.Errorf("список: %w", err)
	}
	out := make([]runs.Run, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		r, err := s.getFile(id)
		if err != nil {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Meta.Started.After(out[j].Meta.Started)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Get читает один запуск.
func (s *FileStore) Get(id string) (runs.Run, error) {
	if !idPattern.MatchString(id) {
		return runs.Run{}, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getFile(id)
}

func (s *FileStore) getFile(id string) (runs.Run, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, "runs", id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return runs.Run{}, ErrNotFound
	}
	if err != nil {
		return runs.Run{}, err
	}
	var r runs.Run
	if err := json.Unmarshal(raw, &r); err != nil {
		return runs.Run{}, fmt.Errorf("разбор %s: %w", id, err)
	}
	return r, nil
}
