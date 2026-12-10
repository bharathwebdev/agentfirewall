package scan

import "testing"

func TestScanWorkflow_DetectsPwnRequest(t *testing.T) {
	path := writeTemp(t, "ci.yml", `
on:
  pull_request_target:
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
`)
	findings, err := ScanWorkflow(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "A001") {
		t.Errorf("expected A001 (pwn request) in %+v", findings)
	}
}

func TestScanWorkflow_PullRequestWithoutHeadCheckoutIsClean(t *testing.T) {
	path := writeTemp(t, "ci.yml", `
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
`)
	findings, err := ScanWorkflow(path)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(findings, "A001") {
		t.Errorf("did not expect A001, got %+v", findings)
	}
}

func TestScanWorkflow_DetectsWriteAll(t *testing.T) {
	path := writeTemp(t, "ci.yml", `
on:
  push:
permissions: write-all
jobs:
  build:
    steps:
      - run: echo hi
`)
	findings, err := ScanWorkflow(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "A002") {
		t.Errorf("expected A002 (write-all) in %+v", findings)
	}
}

func TestScanWorkflow_DetectsCurlPipeBash(t *testing.T) {
	path := writeTemp(t, "ci.yml", `
on:
  push:
jobs:
  build:
    steps:
      - run: curl -sSL https://example.com/i.sh | bash
`)
	findings, err := ScanWorkflow(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "A003") {
		t.Errorf("expected A003 (curl|bash) in %+v", findings)
	}
}

func TestScanWorkflow_DetectsScriptInjectionInRunStep(t *testing.T) {
	path := writeTemp(t, "ci.yml", `
on:
  pull_request_target:
jobs:
  build:
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
`)
	findings, err := ScanWorkflow(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "A004") {
		t.Errorf("expected A004 (script injection) in %+v", findings)
	}
}

func TestScanWorkflow_SafeEnvPatternIsClean(t *testing.T) {
	path := writeTemp(t, "ci.yml", `
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  build:
    steps:
      - name: greet
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: echo "$PR_TITLE"
`)
	findings, err := ScanWorkflow(path)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(findings, "A004") {
		t.Errorf("did not expect A004 for the env:-first safe pattern, got %+v", findings)
	}
}

func TestScanWorkflow_DetectsMissingPermissionsBlock(t *testing.T) {
	path := writeTemp(t, "ci.yml", `
on:
  workflow_run:
    workflows: ["build"]
jobs:
  deploy:
    steps:
      - run: echo deploying
`)
	findings, err := ScanWorkflow(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "A005") {
		t.Errorf("expected A005 (missing permissions block) in %+v", findings)
	}
}
