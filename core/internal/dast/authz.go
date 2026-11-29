// Package dast: матрица ролей (ATHZ) — проверка IDOR и прав доступа.
//
// Сканер не «угадывает» уязвимости: он сверяет фактические коды ответов с
// ожидаемыми для каждой роли. Отклонение (например, роль user получила 200
// на чужой проект, где ожидался 403/404) — находка. Это единственный способ
// проверить авторизацию воспроизводимо: без матрицы ZAP видит только
// анонимный периметр.
package dast

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"code.sarnas.ru/sgate/internal/sarif"
)

// AuthzRole — тестовая роль: откуда брать токен и как его передавать.
type AuthzRole struct {
	TokenEnv string `yaml:"token_env"`
	Header   string `yaml:"header"` // по умолчанию Authorization: Bearer …
	Cookie   string `yaml:"cookie"` // имя cookie, если токен передаётся cookie
}

// AuthzCase — одна проверка: роль, запрос и допустимые коды ответа.
type AuthzCase struct {
	Name     string            `yaml:"name"`
	Role     string            `yaml:"role"`
	Method   string            `yaml:"method"`
	Path     string            `yaml:"path"`
	Body     string            `yaml:"body"`
	Headers  map[string]string `yaml:"headers"`
	Expect   []int             `yaml:"expect"`
	Severity string            `yaml:"severity"` // по умолчанию high
}

// AuthzMatrix — файл сценариев авторизации.
type AuthzMatrix struct {
	Target       string               `yaml:"target"`
	AllowedHosts []string             `yaml:"allowed_hosts"`
	MaxRPS       float64              `yaml:"max_rps"`
	Roles        map[string]AuthzRole `yaml:"roles"`
	Cases        []AuthzCase          `yaml:"cases"`
}

// LoadAuthzMatrix читает матрицу и проверяет, что она вообще выполнима.
func LoadAuthzMatrix(path string) (*AuthzMatrix, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read authz matrix: %w", err)
	}
	var m AuthzMatrix
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse authz matrix: %w", err)
	}
	if m.Target == "" || len(m.Roles) == 0 || len(m.Cases) == 0 {
		return nil, fmt.Errorf("authz matrix: нужны target, roles и cases")
	}
	if m.MaxRPS <= 0 {
		m.MaxRPS = 5
	}
	for i, c := range m.Cases {
		if c.Role == "" || c.Method == "" || c.Path == "" || len(c.Expect) == 0 {
			return nil, fmt.Errorf("authz matrix: case %d: нужны role, method, path, expect", i+1)
		}
		if _, ok := m.Roles[c.Role]; !ok {
			return nil, fmt.Errorf("authz matrix: case %q: роль %q не описана", c.Name, c.Role)
		}
	}
	return &m, nil
}

// Allowed проверяет, что URL входит в разрешённые хосты матрицы.
func (m *AuthzMatrix) Allowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	for _, h := range m.AllowedHosts {
		if strings.EqualFold(u.Hostname(), h) {
			return true
		}
	}
	return false
}

// authzHeader собирает заголовок роли из окружения. Токен не попадает в
// ошибки и отчёт.
func authzHeader(role AuthzRole) (string, string, error) {
	if role.TokenEnv == "" {
		return "", "", fmt.Errorf("роль: не задан token_env")
	}
	token := os.Getenv(role.TokenEnv)
	if token == "" {
		return "", "", fmt.Errorf("роль: env %s пуст", role.TokenEnv)
	}
	if role.Cookie != "" {
		return "Cookie", role.Cookie + "=" + token, nil
	}
	header := role.Header
	if header == "" {
		header = "Authorization"
	}
	if strings.EqualFold(header, "Authorization") {
		return header, "Bearer " + token, nil
	}
	return header, token, nil
}

// RunAuthz выполняет матрицу. Ошибка загрузки матрицы/роли — отказ, а не
// «нет находок»: непроверенная авторизация не считается чистой.
func RunAuthz(ctx context.Context, client *http.Client, m *AuthzMatrix) ([]sarif.Finding, error) {
	if !m.Allowed(m.Target) {
		return nil, fmt.Errorf("authz: target вне scope: %s", m.Target)
	}
	// Редиректы не следуем: 302 на страницу логина — это отклонение, а не 200.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	minInterval := time.Duration(float64(time.Second) / m.MaxRPS)

	var out []sarif.Finding
	for i, c := range m.Cases {
		if i > 0 {
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-time.After(minInterval):
			}
		}
		role := m.Roles[c.Role]
		header, value, err := authzHeader(role)
		if err != nil {
			return nil, fmt.Errorf("case %q: %w", c.Name, err)
		}

		path := os.ExpandEnv(c.Path)
		// Query сохраняем отдельно: JoinPath экранирует «?».
		pathPart, query, _ := strings.Cut(path, "?")
		rawURL, err := url.JoinPath(m.Target, pathPart)
		if err != nil {
			return nil, fmt.Errorf("case %q: path: %w", c.Name, err)
		}
		if query != "" {
			rawURL += "?" + query
		}
		if !m.Allowed(rawURL) {
			return nil, fmt.Errorf("case %q: URL вне scope: %s", c.Name, rawURL)
		}

		method := strings.ToUpper(c.Method)
		payload := os.ExpandEnv(c.Body)
		req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("case %q: %w", c.Name, err)
		}
		req.Header.Set(header, value)
		for k, v := range c.Headers {
			req.Header.Set(k, os.ExpandEnv(v))
		}

		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("case %q: запрос: %w", c.Name, err)
		}
		// Тело ответа — доказательство доступа: при IDOR там чужие данные.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()

		if containsStatus(c.Expect, resp.StatusCode) {
			continue
		}
		sev := c.Severity
		if sev == "" {
			sev = "high"
		}
		msg := fmt.Sprintf("%s: роль %s получила %d, ожидалось %s",
			c.Name, c.Role, resp.StatusCode, joinStatuses(c.Expect))
		sum := sha1.Sum([]byte("authz-matrix|" + rawURL + "|" + c.Role + "|" + msg))
		out = append(out, sarif.Finding{
			Analyzer:    "authz",
			RuleID:      "authz-matrix",
			Severity:    sev,
			Message:     msg,
			File:        rawURL,
			Line:        1,
			Fingerprint: hex.EncodeToString(sum[:]),
			Evidence: &sarif.Evidence{
				Method:          method,
				URL:             rawURL,
				RequestHeaders:  maskedHeaders(req.Header, role),
				RequestBody:     clip(payload, 400),
				Status:          resp.StatusCode,
				ResponseHeaders: responseHeaders(resp.Header),
				ResponseBody:    clip(string(body), 600),
			},
		})
	}
	Annotate(out)
	return out, nil
}

// maskedHeaders отдаёт заголовки запроса без секретов. Значение токена
// заменяется на имя переменной (${ROLE_TOKEN}), чтобы находку можно было
// воспроизвести curl'ом, не храня в кабинете рабочий токен.
func maskedHeaders(h http.Header, role AuthzRole) map[string]string {
	placeholder := "…"
	if role.TokenEnv != "" {
		placeholder = "${" + role.TokenEnv + "}"
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		val := strings.Join(v, ", ")
		if secretHeader(k) {
			if strings.EqualFold(k, "Cookie") && role.Cookie != "" {
				val = role.Cookie + "=" + placeholder
			} else {
				val = placeholder
				if strings.EqualFold(k, "Authorization") {
					val = "Bearer " + placeholder
				}
			}
		}
		out[k] = val
	}
	return out
}

// responseHeaders оставляет заголовки, которые объясняют ответ.
func responseHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"Content-Type", "Content-Length", "Location", "WWW-Authenticate", "X-Frame-Options", "Content-Security-Policy"} {
		if v := h.Get(k); v != "" {
			out[k] = clip(v, 200)
		}
	}
	return out
}

func secretHeader(name string) bool {
	n := strings.ToLower(name)
	for _, part := range []string{"authorization", "cookie", "token", "api-key", "apikey", "secret"} {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

// clip ограничивает строку по рунам, чтобы отчёт не раздувался.
func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func containsStatus(list []int, got int) bool {
	for _, want := range list {
		if want == got {
			return true
		}
	}
	return false
}

func joinStatuses(list []int) string {
	parts := make([]string, 0, len(list))
	for _, v := range list {
		parts = append(parts, fmt.Sprint(v))
	}
	return strings.Join(parts, "/")
}
