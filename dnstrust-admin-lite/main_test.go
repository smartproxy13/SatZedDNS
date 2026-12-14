package main

import (
	"bytes"
	"html/template"
	"os"
	"strings"
	"testing"
)

// Regression: index.html pernah terpotong ("... [truncated]") sehingga
// template.Execute gagal dan dashboard tampil blank dengan status 200.
func TestIndexTemplateRenders(t *testing.T) {
	raw, err := os.ReadFile("web/static/index.html")
	if err != nil {
		t.Fatalf("baca index.html: %v", err)
	}
	if strings.Contains(string(raw), "[truncated]") {
		t.Fatalf("index.html mengandung marker '[truncated]' — file terpotong")
	}
	tmpl, err := template.ParseFiles("web/static/index.html")
	if err != nil {
		t.Fatalf("parse index.html: %v", err)
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, map[string]string{"CSRF": "token", "Version": "0.0.0-test"}); err != nil {
		t.Fatalf("execute index.html: %v", err)
	}
	html := out.String()
	if len(html) < 5000 {
		t.Fatalf("output template terlalu pendek (%d byte)", len(html))
	}
	for _, want := range []string{"</html>", "assets/web/app.js", "assets/web/lite.js"} {
		if !strings.Contains(html, want) {
			t.Fatalf("output template tidak memuat %q", want)
		}
	}
}
