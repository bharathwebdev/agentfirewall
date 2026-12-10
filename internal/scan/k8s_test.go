package scan

import "testing"

func TestScanKubernetes_DetectsPrivileged(t *testing.T) {
	path := writeTemp(t, "pod.yaml", `
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: worker
      securityContext:
        privileged: true
      resources:
        limits:
          cpu: "100m"
`)
	findings, err := ScanKubernetes(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "K001") {
		t.Errorf("expected K001 (privileged) in %+v", findings)
	}
}

func TestScanKubernetes_DetectsHostNetwork(t *testing.T) {
	path := writeTemp(t, "pod.yaml", `
apiVersion: v1
kind: Pod
spec:
  hostNetwork: true
  containers:
    - name: worker
      resources:
        limits:
          cpu: "100m"
`)
	findings, err := ScanKubernetes(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "K002") {
		t.Errorf("expected K002 (hostNetwork) in %+v", findings)
	}
}

func TestScanKubernetes_DetectsMissingResourceLimits(t *testing.T) {
	path := writeTemp(t, "pod.yaml", `
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: worker
`)
	findings, err := ScanKubernetes(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "K003") {
		t.Errorf("expected K003 (missing limits) in %+v", findings)
	}
}

func TestScanKubernetes_WithLimitsIsClean(t *testing.T) {
	path := writeTemp(t, "pod.yaml", `
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: worker
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      resources:
        limits:
          cpu: "100m"
          memory: "128Mi"
`)
	findings, err := ScanKubernetes(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings, got %+v", findings)
	}
}

func TestScanKubernetes_DetectsRunAsRoot(t *testing.T) {
	path := writeTemp(t, "pod.yaml", `
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: worker
      securityContext:
        runAsUser: 0
      resources:
        limits:
          cpu: "100m"
`)
	findings, err := ScanKubernetes(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "K004") {
		t.Errorf("expected K004 (runAsUser 0) in %+v", findings)
	}
}
