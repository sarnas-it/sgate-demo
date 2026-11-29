// Перебор пароля: проверка слабых учётных данных и отсутствия ограничения
// попыток. Работает только по согласованному стенду и только по именам из
// списка — перебор «вслепую» по живым пользователям не поддерживается.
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
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"code.sarnas.ru/sgate/internal/sarif"
)

// BruteConfig — файл проверки входа: куда логиниться, кого и чем проверять.
type BruteConfig struct {
	Scope   `yaml:",inline"`
	Login   BruteLogin   `yaml:"login"`
	Users   []string     `yaml:"users"`
	Weak    []string     `yaml:"passwords"` // список слабых паролей
	Lockout BruteLockout `yaml:"lockout"`
}

// BruteLogin — форма входа. ${username} и ${password} подставляются.
type BruteLogin struct {
	Path    string            `yaml:"path"`
	Method  string            `yaml:"method"`
	Body    string            `yaml:"body"`
	Headers map[string]string `yaml:"headers"`
	Success []int             `yaml:"success"` // по умолчанию 2xx
}

// BruteLockout — сколько неудачных попыток подряд и какая реакция считается
// защитой (429 Too Many Requests, 423 Locked, временная блокировка).
type BruteLockout struct {
	Before int   `yaml:"before"` // по умолчанию 6
	Expect []int `yaml:"expect"` // по умолчанию 429, 423
}

// LoadBrute читает конфигурацию перебора.
func LoadBrute(path string) (*BruteConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read brute config: %w", err)
	}
	var c BruteConfig
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("parse brute config: %w", err)
	}
	if err := c.Scope.normalize(); err != nil {
		return nil, err
	}
	if c.Login.Path == "" {
		return nil, fmt.Errorf("brute.login.path обязателен")
	}
	if len(c.Users) == 0 {
		return nil, fmt.Errorf("brute.users пуст: перебор без списка пользователей запрещён")
	}
	if len(c.Weak) == 0 {
		return nil, fmt.Errorf("brute.passwords пуст")
	}
	if c.Login.Body == "" {
		return nil, fmt.Errorf("brute.login.body обязателен")
	}
	if c.Login.Method == "" {
		c.Login.Method = http.MethodPost
	}
	if len(c.Lockout.Expect) == 0 {
		c.Lockout.Expect = []int{http.StatusTooManyRequests, http.StatusLocked}
	}
	if c.Lockout.Before <= 0 {
		c.Lockout.Before = 6
	}
	return &c, nil
}

// loginTokenRe скрывает выданные токены в теле ответа: доказательство не
// должно превращаться в утечку рабочего доступа.
var loginTokenRe = regexp.MustCompile(`(?i)("(?:access_|refresh_)?token"\s*:\s*)"[^"]*"`)

// RunBrute перебирает пароли из списка для указанных пользователей и
// проверяет, ограничивает ли вход число попыток.
func RunBrute(ctx context.Context, client *http.Client, c *BruteConfig) ([]sarif.Finding, error) {
	loginURL, err := joinURL(c.Target, c.Login.Path)
	if err != nil {
		return nil, fmt.Errorf("brute: %w", err)
	}
	if !c.Allowed(loginURL) {
		return nil, fmt.Errorf("brute: URL вне scope: %s", loginURL)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	interval := time.Duration(float64(time.Second) / float64(c.MaxRPS))

	attempt := func(user, password string) (*http.Response, string, error) {
		body := strings.NewReplacer("${username}", user, "${password}", password).Replace(c.Login.Body)
		req, err := http.NewRequestWithContext(ctx, strings.ToUpper(c.Login.Method), loginURL, strings.NewReader(body))
		if err != nil {
			return nil, "", err
		}
		for k, v := range c.Login.Headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		return resp, clip(string(raw), 600), nil
	}

	// Задержка между запросами: перебор не должен превращаться в DoS.
	wait := func() {
		select {
		case <-ctx.Done():
		case <-time.After(interval):
		}
	}

	var out []sarif.Finding
	for i, user := range c.Users {
		if i > 0 {
			wait()
		}
		for n, password := range c.Weak {
			if n > 0 {
				wait()
			}
			resp, body, err := attempt(user, password)
			if err != nil {
				return out, fmt.Errorf("brute: %s: %w", user, err)
			}
			if !c.loginOK(resp.StatusCode) {
				continue
			}
			msg := fmt.Sprintf("пользователь %s вошёл с паролем из списка слабых «%s» (попытка %d)", user, password, n+1)
			sum := sha1.Sum([]byte("brute-weak|" + loginURL + "|" + user))
			out = append(out, sarif.Finding{
				Analyzer: "brute-force", RuleID: "brute-weak-password", Severity: "high",
				Message: msg, File: loginURL, Line: 1, Fingerprint: hex.EncodeToString(sum[:]),
				Evidence: &sarif.Evidence{
					Method:          strings.ToUpper(c.Login.Method),
					URL:             loginURL,
					RequestHeaders:  requestHeadersForEvidence(c.Login.Headers),
					RequestBody:     strings.NewReplacer("${username}", user, "${password}", password).Replace(c.Login.Body),
					Status:          resp.StatusCode,
					ResponseHeaders: responseHeaders(resp.Header),
					ResponseBody:    loginTokenRe.ReplaceAllString(body, `${1}"…"`),
				},
			})
			break // пароль найден — остальные для этого пользователя не нужны
		}
	}

	if f := checkLockout(ctx, client, c, loginURL, attempt); f != nil {
		out = append(out, *f)
	}
	Annotate(out)
	return out, nil
}

// checkLockout: серия неверных паролей. Если сервер продолжает отвечать
// «неверный пароль», перебор ничем не ограничен.
func checkLockout(ctx context.Context, client *http.Client, c *BruteConfig, loginURL string, attempt func(string, string) (*http.Response, string, error)) *sarif.Finding {
	user := c.Users[0]
	interval := time.Duration(float64(time.Second) / float64(c.MaxRPS))
	var last *http.Response
	var lastBody string
	for i := 0; i < c.Lockout.Before; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(interval):
			}
		}
		resp, body, err := attempt(user, fmt.Sprintf("sg-%s-%d!", user, i))
		if err != nil {
			return nil
		}
		last, lastBody = resp, body
		if containsStatus(c.Lockout.Expect, resp.StatusCode) {
			return nil // защита есть
		}
	}
	if last == nil {
		return nil
	}
	msg := fmt.Sprintf("вход не ограничивает перебор: после %d неудачных попыток ответ %d, а не 429/423", c.Lockout.Before, last.StatusCode)
	sum := sha1.Sum([]byte("brute-lockout|" + loginURL))
	return &sarif.Finding{
		Analyzer: "brute-force", RuleID: "brute-no-lockout", Severity: "medium",
		Message: msg, File: loginURL, Line: 1, Fingerprint: hex.EncodeToString(sum[:]),
		Evidence: &sarif.Evidence{
			Method:          strings.ToUpper(c.Login.Method),
			URL:             loginURL,
			RequestHeaders:  requestHeadersForEvidence(c.Login.Headers),
			RequestBody:     fmt.Sprintf("неверный пароль, %d попыток подряд", c.Lockout.Before),
			Status:          last.StatusCode,
			ResponseHeaders: responseHeaders(last.Header),
			ResponseBody:    clip(lastBody, 300),
		},
	}
}

func (c *BruteConfig) loginOK(status int) bool {
	if len(c.Login.Success) == 0 {
		return status >= 200 && status < 300
	}
	return containsStatus(c.Login.Success, status)
}

// requestHeadersForEvidence — заголовки формы без секретов (их там и нет).
func requestHeadersForEvidence(h map[string]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		if secretHeader(k) {
			out[k] = "…"
			continue
		}
		out[k] = v
	}
	return out
}

func joinURL(base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	if path == "" {
		return u.String(), nil
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path, nil
	}
	p, q, _ := strings.Cut(path, "?")
	u.Path = strings.TrimSuffix(u.Path, "/") + "/" + strings.TrimPrefix(p, "/")
	if q != "" {
		u.RawQuery = q
	}
	return u.String(), nil
}
