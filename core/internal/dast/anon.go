// Поиск незакрытых ручек: запросы без авторизации по известным и найденным
// адресам. Ручка, которая отдаёт данные без токена, — находка, а не «так
// задумано»: ожидаемые ответы (401/403/редирект) задаются в конфиге.
package dast

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"code.sarnas.ru/sgate/internal/sarif"
)

// AnonConfig — список ручек и допустимые ответы без авторизации.
type AnonConfig struct {
	Scope    `yaml:",inline"`
	Paths    []string `yaml:"paths"`
	Discover bool     `yaml:"discover"` // добавить адреса из HTML/sitemap/OpenAPI
	Allow    []string `yaml:"allow"`    // публичные префиксы: /login, /health
	Expected []int    `yaml:"expected"` // коды, которые здесь допустимы (например, 404)
}

// LoadAnon читает конфигурацию проверки доступа.
func LoadAnon(path string) (*AnonConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read anon config: %w", err)
	}
	var c AnonConfig
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("parse anon config: %w", err)
	}
	if err := c.Scope.normalize(); err != nil {
		return nil, err
	}
	if len(c.Paths) == 0 && !c.Discover {
		return nil, fmt.Errorf("anon: нужен paths или discover: true")
	}
	return &c, nil
}

// RunAnon проверяет адреса без авторизации. Находка — ответ 2xx на ручке,
// которая не входит в список публичных.
func RunAnon(ctx context.Context, client *http.Client, c *AnonConfig) ([]sarif.Finding, error) {
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	targets := make([]string, 0, len(c.Paths)+16)
	seen := map[string]bool{}
	add := func(raw string) {
		if raw == "" || seen[raw] {
			return
		}
		seen[raw] = true
		targets = append(targets, raw)
	}
	for _, p := range c.Paths {
		u, err := joinURL(c.Target, p)
		if err != nil {
			return nil, fmt.Errorf("anon: %s: %w", p, err)
		}
		add(u)
	}
	if c.Discover {
		found, err := Discover(ctx, client, &c.Scope)
		if err != nil {
			return nil, fmt.Errorf("anon: обход: %w", err)
		}
		for _, u := range Filter(found, &c.Scope) {
			add(u)
		}
	}
	sort.Strings(targets)

	interval := time.Duration(float64(time.Second) / float64(c.MaxRPS))
	var out []sarif.Finding
	for i, raw := range targets {
		if i > 0 {
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-time.After(interval):
			}
		}
		if !c.Allowed(raw) || c.isPublic(raw) {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return out, fmt.Errorf("anon: %s: %w", raw, err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return out, fmt.Errorf("anon: %s: %w", raw, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue // 401/403/3xx/404 — закрыто или не существует
		}
		if containsStatus(c.Expected, resp.StatusCode) {
			continue
		}
		sum := sha1.Sum([]byte("anon-access|" + raw))
		msg := fmt.Sprintf("ручка %s отвечает %d без авторизации", pathOf(raw), resp.StatusCode)
		out = append(out, sarif.Finding{
			Analyzer: "anon-access", RuleID: "anon-open-endpoint", Severity: "high",
			Message: msg, File: raw, Line: 1, Fingerprint: hex.EncodeToString(sum[:]),
			Evidence: &sarif.Evidence{
				Method:          http.MethodGet,
				URL:             raw,
				Status:          resp.StatusCode,
				ResponseHeaders: responseHeaders(resp.Header),
				ResponseBody:    clip(string(body), 600),
			},
		})
	}
	Annotate(out)
	return out, nil
}

// isPublic — адрес входит в список публичных префиксов.
func (c *AnonConfig) isPublic(raw string) bool {
	p := pathOf(raw)
	for _, allow := range c.Allow {
		if allow != "" && strings.HasPrefix(p, allow) {
			return true
		}
	}
	return false
}

func pathOf(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			raw = rest[j:]
		}
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if raw == "" {
		return "/"
	}
	return raw
}
