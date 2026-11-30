package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"code.sarnas.ru/sgate/internal/runs"
)

// cmdUpload отправляет результат в кабинет SGATE. Один и тот же код для
// GitHub, GitLab, Gitea/Forgejo, GitFlic, GitVerse и Jenkins: интеграциям не
// нужен отдельный скрипт.
func cmdUpload(args []string) (int, error) {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	kind := fs.String("kind", "run", "run | sca | dast")
	path := fs.String("path", "", "каталог запусков, каталог запуска или JSON-файл")
	url := fs.String("url", os.Getenv("CABINET_URL"), "адрес кабинета (CABINET_URL)")
	token := fs.String("token", os.Getenv("CABINET_TOKEN"), "токен проекта (CABINET_TOKEN)")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if *url == "" || *token == "" {
		return 2, fmt.Errorf("нужны CABINET_URL и CABINET_TOKEN (флаги -url/-token)")
	}
	*kind = strings.ToLower(strings.TrimSpace(*kind))
	if *kind != "run" && *kind != "sca" && *kind != "dast" {
		return 2, fmt.Errorf("kind: run, sca или dast")
	}

	var body []byte
	var err error
	if *kind == "run" {
		body, err = runPayload(*path)
	} else {
		if *path == "" {
			return 2, fmt.Errorf("нужен -path")
		}
		body, err = os.ReadFile(*path)
	}
	if err != nil {
		return 2, err
	}

	pathByKind := map[string]string{"run": "runs", "sca": "sca", "dast": "dast"}
	endpoint := strings.TrimRight(*url, "/") + "/api/v1/" + pathByKind[*kind]
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 2, err
	}
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 1, fmt.Errorf("кабинет: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusCreated {
		return 1, fmt.Errorf("кабинет ответил %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	fmt.Fprintf(os.Stderr, "загружено в кабинет: %s\n", strings.TrimSpace(string(raw)))
	return 0, nil
}

// runPayload собирает {"meta":…,"findings":…} из каталога запуска или
// берёт самый свежий запуск из каталога хранилища.
func runPayload(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("нужен -path: каталог запусков")
	}
	dir := path
	if _, err := os.Stat(filepath.Join(dir, "meta.json")); err != nil {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("каталог запусков: %w", err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				if _, err := os.Stat(filepath.Join(dir, e.Name(), "meta.json")); err == nil {
					names = append(names, e.Name())
				}
			}
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("в %s нет каталогов запусков (meta.json)", dir)
		}
		sort.Strings(names)
		dir = filepath.Join(dir, names[len(names)-1])
	}
	r, err := runs.Load(dir)
	if err != nil {
		return nil, fmt.Errorf("запуск %s: %w", dir, err)
	}
	return json.Marshal(r)
}
