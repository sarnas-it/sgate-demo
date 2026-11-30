package cabinet

import "html/template"

// Integration — готовый конфиг для системы сборки: имя, путь и содержимое.
type Integration struct {
	Name    string
	File    string
	Snippet template.HTML
}

const integrationCommon = `# Требуются бинарники SGATE в PATH: sgate (SAST/загрузка), deps (SCA),
# для DAST — sgatedast. Секреты: SGATE_CABINET_URL и SGATE_CABINET_TOKEN.
#
# SCA:   deps scan --repo . --json sca.json && sgate upload -kind sca -path sca.json
# DAST:  DAST_CONFIRM=1 sgatedast anon -config dast/anon.yaml -cabinet-out dast.json \
#        && sgate upload -kind dast -path dast.json
`

// Integrations — конфиги для популярных систем, включая работающие в РФ.
func Integrations() []Integration {
	return []Integration{
		{"GitHub Actions", ".github/workflows/sgate.yml", template.HTML(integrationCommon + `
name: sgate
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    env:
      CABINET_URL: ${{ secrets.SGATE_CABINET_URL }}
      CABINET_TOKEN: ${{ secrets.SGATE_CABINET_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - name: SGATE SAST
        run: sgate -repo . -config analyzers.yaml -format sarif -block high --record runs
      - name: Upload run
        if: always()
        run: sgate upload -kind run -path runs
`)},
		{"GitLab CI", ".gitlab-ci.yml", template.HTML(integrationCommon + `
stages: [security]

sgate:
  stage: security
  image: golang:1.24
  variables:
    CABINET_URL: $SGATE_CABINET_URL
    CABINET_TOKEN: $SGATE_CABINET_TOKEN
  script:
    - sgate -repo . -config analyzers.yaml -format sarif -block high --record runs
    - sgate upload -kind run -path runs
  artifacts:
    when: always
    paths: [runs, sgate.sarif]
`)},
		{"Gitea Actions", ".gitea/workflows/sgate.yml", template.HTML(integrationCommon + `
name: sgate
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    env:
      CABINET_URL: ${{ secrets.SGATE_CABINET_URL }}
      CABINET_TOKEN: ${{ secrets.SGATE_CABINET_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - name: SGATE SAST
        run: sgate -repo . -config analyzers.yaml -format sarif -block high --record runs
      - name: Upload run
        if: always()
        run: sgate upload -kind run -path runs
`)},
		{"Forgejo Actions", ".forgejo/workflows/sgate.yml", template.HTML(integrationCommon + `
name: sgate
on: [push, pull_request]
jobs:
  security:
    runs-on: docker
    container: golang:1.24
    env:
      CABINET_URL: ${{ secrets.SGATE_CABINET_URL }}
      CABINET_TOKEN: ${{ secrets.SGATE_CABINET_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - name: SGATE SAST
        run: sgate -repo . -config analyzers.yaml -format sarif -block high --record runs
      - name: Upload run
        if: always()
        run: sgate upload -kind run -path runs
`)},
		{"GitFlic CI", "gitflic-ci.yaml", template.HTML(integrationCommon + `
stages: [security]

sgate:
  stage: security
  image:
    name: golang:1.24
  variables:
    CABINET_URL: $SGATE_CABINET_URL
    CABINET_TOKEN: $SGATE_CABINET_TOKEN
  script:
    - sgate -repo . -config analyzers.yaml -format sarif -block high --record runs
    - sgate upload -kind run -path runs
  artifacts:
    when: always
    paths:
      - runs/
      - sgate.sarif
`)},
		{"GitVerse Actions", ".gitverse/workflows/sgate.yaml", template.HTML(integrationCommon + `
name: sgate
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    env:
      CABINET_URL: ${{ secrets.SGATE_CABINET_URL }}
      CABINET_TOKEN: ${{ secrets.SGATE_CABINET_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - name: SGATE SAST
        run: sgate -repo . -config analyzers.yaml -format sarif -block high --record runs
      - name: Upload run
        if: always()
        run: sgate upload -kind run -path runs
`)},
		{"Jenkins", "Jenkinsfile", template.HTML(integrationCommon + `
pipeline {
  agent any
  environment {
    CABINET_URL   = credentials('sgate-cabinet-url')
    CABINET_TOKEN = credentials('sgate-cabinet-token')
  }
  stages {
    stage('SGATE') {
      steps {
        sh 'sgate -repo . -config analyzers.yaml -format sarif -block high --record runs || true'
        sh 'sgate upload -kind run -path runs'
      }
    }
  }
}
`)},
	}
}
