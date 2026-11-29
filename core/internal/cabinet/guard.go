package cabinet

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// loginGuard ограничивает попытки входа: по адресу и по учётной записи.
// Без этого кабинет с результатами сканов перебирается словарём за минуты.
type loginGuard struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	byIP    map[string]*attempts
	byLogin map[string]*attempts
	now     func() time.Time
}

type attempts struct {
	n     int
	until time.Time // до какого времени вход заблокирован
}

func newLoginGuard(max int, window time.Duration) *loginGuard {
	if max <= 0 {
		max = 10
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	return &loginGuard{
		max:     max,
		window:  window,
		byIP:    map[string]*attempts{},
		byLogin: map[string]*attempts{},
		now:     time.Now,
	}
}

// Blocked возвращает, сколько ещё ждать, если вход запрещён.
func (g *loginGuard) Blocked(ip, login string) (time.Duration, bool) {
	login = strings.ToLower(strings.TrimSpace(login))
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	wait := time.Duration(0)
	blocked := false
	for _, a := range []*attempts{g.byIP[ip], g.byLogin[login]} {
		if a == nil || !a.until.After(now) {
			continue
		}
		blocked = true
		if d := a.until.Sub(now); d > wait {
			wait = d
		}
	}
	return wait, blocked
}

// Fail фиксирует неудачную попытку; после max попыток ключ блокируется
// на window.
func (g *loginGuard) Fail(ip, login string) {
	login = strings.ToLower(strings.TrimSpace(login))
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inc(g.byIP, ip)
	g.inc(g.byLogin, login)
}

func (g *loginGuard) inc(m map[string]*attempts, key string) {
	now := g.now()
	a := m[key]
	if a == nil || (!a.until.IsZero() && a.until.Before(now)) {
		a = &attempts{}
		m[key] = a
	}
	a.n++
	if a.n >= g.max {
		a.until = now.Add(g.window)
		a.n = 0
	}
}

// Reset очищает счётчики после успешного входа: человек доказал, что знает
// пароль, держать его за прежние ошибки незачем.
func (g *loginGuard) Reset(ip, login string) {
	login = strings.ToLower(strings.TrimSpace(login))
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.byIP, ip)
	delete(g.byLogin, login)
}

// clientIP берёт адрес из X-Forwarded-For (кабинет стоит за gateway) или из
// соединения. Первый адрес — клиентский; остальное добавляет прокси.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if first, _, ok := strings.Cut(xff, ","); ok {
			return strings.TrimSpace(first)
		}
		return strings.TrimSpace(xff)
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
