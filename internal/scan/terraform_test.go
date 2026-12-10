package scan

import "testing"

func TestScanTerraform_DetectsOpenIngress(t *testing.T) {
	path := writeTemp(t, "main.tf", `
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
	findings, err := ScanTerraform(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "T001") {
		t.Errorf("expected T001 (open ingress) in %+v", findings)
	}
}

func TestScanTerraform_EgressToInternetIsClean(t *testing.T) {
	path := writeTemp(t, "main.tf", `
resource "aws_security_group" "web" {
  egress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
	findings, err := ScanTerraform(path)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(findings, "T001") {
		t.Errorf("did not expect T001 for egress rule, got %+v", findings)
	}
}

func TestScanTerraform_DetectsWildcardIAM(t *testing.T) {
	path := writeTemp(t, "main.tf", `
resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Statement = [{
      Action   = "*"
      Resource = "*"
    }]
  })
}
`)
	findings, err := ScanTerraform(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "T002") {
		t.Errorf("expected T002 (wildcard IAM) in %+v", findings)
	}
}

func TestScanTerraform_DetectsPublicDB(t *testing.T) {
	path := writeTemp(t, "main.tf", `
resource "aws_db_instance" "main" {
  publicly_accessible = true
}
`)
	findings, err := ScanTerraform(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "T003") {
		t.Errorf("expected T003 (public db) in %+v", findings)
	}
}

func TestScanTerraform_DetectsHardcodedSecret(t *testing.T) {
	path := writeTemp(t, "main.tf", `
resource "aws_db_instance" "main" {
  password = "sup3rSecretValue1"
}
`)
	findings, err := ScanTerraform(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "T004") {
		t.Errorf("expected T004 (hardcoded secret) in %+v", findings)
	}
}

func TestScanTerraform_VariableReferenceIsClean(t *testing.T) {
	path := writeTemp(t, "main.tf", `
resource "aws_db_instance" "main" {
  password            = var.db_password
  publicly_accessible = false
}
`)
	findings, err := ScanTerraform(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings for variable-referenced password, got %+v", findings)
	}
}

func TestScanTerraform_DetectsPublicS3ACL(t *testing.T) {
	path := writeTemp(t, "main.tf", `
resource "aws_s3_bucket_acl" "assets" {
  acl = "public-read-write"
}
`)
	findings, err := ScanTerraform(path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "T005") {
		t.Errorf("expected T005 (public S3 ACL) in %+v", findings)
	}
}
