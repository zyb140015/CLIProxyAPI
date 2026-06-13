package management

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

func TestDownloadAuthFile_ReturnsFile(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	fileName := "download-user.json"
	expected := []byte(`{"type":"codex"}`)
	if err := os.WriteFile(filepath.Join(authDir, fileName), expected, 0o600); err != nil {
		t.Fatalf("failed to write auth file: %v", err)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name="+url.QueryEscape(fileName), nil)
	h.DownloadAuthFile(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected download status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	if got := rec.Body.Bytes(); string(got) != string(expected) {
		t.Fatalf("unexpected download content: %q", string(got))
	}
}

func TestDownloadAuthFile_RejectsPathSeparators(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)

	for _, name := range []string{
		"../external/secret.json",
		`..\\external\\secret.json`,
		"nested/secret.json",
		`nested\\secret.json`,
	} {
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name="+url.QueryEscape(name), nil)
		h.DownloadAuthFile(ctx)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected %d for name %q, got %d with body %s", http.StatusBadRequest, name, rec.Code, rec.Body.String())
		}
	}
}

func TestDownloadAuthFilesBatch_ReturnsZip(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	files := map[string]string{
		"alpha.json": `{"type":"codex"}`,
		"beta.json":  `{"type":"claude"}`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(authDir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("failed to write auth file %s: %v", name, err)
		}
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	body := bytes.NewBufferString(`{"names":["alpha.json","beta.json","alpha.json"]}`)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/v0/management/auth-files/download-batch", body)
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.DownloadAuthFilesBatch(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected download status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/zip" {
		t.Fatalf("expected application/zip content type, got %q", got)
	}
	if got := rec.Header().Get("Content-Disposition"); !strings.Contains(got, "auth-files-") || !strings.Contains(got, ".zip") {
		t.Fatalf("unexpected content disposition %q", got)
	}

	reader, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("failed to read zip archive: %v", err)
	}
	gotFiles := make(map[string]string, len(reader.File))
	for _, file := range reader.File {
		rc, errOpen := file.Open()
		if errOpen != nil {
			t.Fatalf("failed to open zip file %s: %v", file.Name, errOpen)
		}
		data, errRead := io.ReadAll(rc)
		if errClose := rc.Close(); errClose != nil {
			t.Fatalf("failed to close zip file %s: %v", file.Name, errClose)
		}
		if errRead != nil {
			t.Fatalf("failed to read zip file %s: %v", file.Name, errRead)
		}
		gotFiles[file.Name] = string(data)
	}
	if len(gotFiles) != len(files) {
		t.Fatalf("expected %d files in zip, got %d: %#v", len(files), len(gotFiles), gotFiles)
	}
	for name, want := range files {
		if got := gotFiles[name]; got != want {
			t.Fatalf("zip file %s = %q, want %q", name, got, want)
		}
	}
}

func TestDownloadAuthFilesBatch_RejectsPathSeparators(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)

	for _, body := range []string{
		`{"names":["../external/secret.json"]}`,
		`{"names":["..\\external\\secret.json"]}`,
		`["nested/secret.json"]`,
		`["nested\\secret.json"]`,
	} {
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/v0/management/auth-files/download-batch", bytes.NewBufferString(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		h.DownloadAuthFilesBatch(ctx)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected %d for body %q, got %d with body %s", http.StatusBadRequest, body, rec.Code, rec.Body.String())
		}
	}
}
