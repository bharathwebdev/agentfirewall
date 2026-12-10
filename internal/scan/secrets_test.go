package scan

import "testing"

func TestScanForSecrets_DetectsAWSKey(t *testing.T) {
	path := writeTemp(t, "config.txt", "aws_key = AKIAABCDEFGHIJKLMNOP\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "S001") {
		t.Errorf("expected S001 (AWS key) in %+v", findings)
	}
}

func TestScanForSecrets_DetectsPrivateKeyBlock(t *testing.T) {
	path := writeTemp(t, "id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAK...\n-----END RSA PRIVATE KEY-----\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "S001") {
		t.Errorf("expected S001 (private key) in %+v", findings)
	}
}

func TestScanForSecrets_DetectsGenericAssignment(t *testing.T) {
	path := writeTemp(t, "config.env", "BILLING_SECRET_KEY=notarealkeyABC123456789\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "S002") {
		t.Errorf("expected S002 (generic secret assignment) in %+v", findings)
	}
}

func TestScanForSecrets_PlaceholderIsClean(t *testing.T) {
	path := writeTemp(t, "config.env.example", "STRIPE_SECRET_KEY=changeme\nPRIVATE_TOKEN=your_api_key_here\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for placeholder values, got %+v", findings)
	}
}

func TestScanForSecrets_VariableReferenceIsClean(t *testing.T) {
	path := writeTemp(t, "main.tf", "password = var.db_password_from_secrets_manager\n")
	findings, err := ScanForSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for a variable reference, got %+v", findings)
	}
}
