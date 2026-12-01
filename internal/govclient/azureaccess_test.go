package govclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAzureAccess(t *testing.T) {
	var gotPath, gotQuery, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery, gotAuth = r.URL.EscapedPath(), r.URL.Query().Get("provider"), r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/p3dx/internal/fl/azure-access/sub-1":
			_, _ = w.Write([]byte(`{"status":"SUCCESS","tenant_id":"t-guid","vm_size":"Standard_B2s_v2","access_token":"secret.jwt.token","expires_at":"2026-11-30T12:00:00Z"}`))
		case "/p3dx/internal/fl/azure-access/no-exp":
			_, _ = w.Write([]byte(`{"status":"SUCCESS","tenant_id":"t","access_token":"a.b.c","expires_at":""}`))
		case "/p3dx/internal/fl/azure-access/boom":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"status":"FAILED","error":"FORBIDDEN"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status":"FAILED","error":"AZURE_ACCESS_NOT_FOUND"}`))
		}
	}))
	defer srv.Close()

	// The route lives at gov_layer's root, not under /api/v1.
	c := New(srv.URL+"/api/v1", staticToken("svc-token"))
	a, err := c.AzureAccess(context.Background(), "sub-1", "prov a")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/p3dx/internal/fl/azure-access/sub-1" || gotQuery != "prov a" || gotAuth != "Bearer svc-token" {
		t.Fatalf("path %q, provider %q, auth %q", gotPath, gotQuery, gotAuth)
	}
	want := AzureAccess{TenantID: "t-guid", VMSize: "Standard_B2s_v2",
		AccessToken: "secret.jwt.token", ExpiresAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	if *a != want {
		t.Fatalf("access = %#v", *a)
	}
	if s := fmt.Sprintf("%v %+v %s", *a, *a, a); strings.Contains(s, "secret.jwt.token") {
		t.Fatalf("token leaks through formatting: %s", s)
	}

	// SetRootURL overrides the derived root.
	c2 := New("http://unused.invalid/api/v1", staticToken("svc-token"))
	c2.SetRootURL(srv.URL + "/")
	if a, err := c2.AzureAccess(context.Background(), "no-exp", "p"); err != nil || !a.ExpiresAt.IsZero() {
		t.Fatalf("no-exp: %v, %v", a, err)
	}

	if _, err := c.AzureAccess(context.Background(), "missing", "p"); !errors.Is(err, ErrAzureAccessNotFound) {
		t.Fatalf("404: want ErrAzureAccessNotFound, got %v", err)
	}
	if _, err := c.AzureAccess(context.Background(), "boom", "p"); err == nil || errors.Is(err, ErrAzureAccessNotFound) || !strings.Contains(err.Error(), "403") {
		t.Fatalf("403: got %v", err)
	}
}

func TestTeardownNotify(t *testing.T) {
	var gotPath, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		b := new(strings.Builder)
		_, _ = io.Copy(b, r.Body)
		gotBody = b.String()
		if strings.Contains(gotBody, "boom") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := New(srv.URL+"/api/v1", func() (string, error) { return "svc", nil })
	err := c.TeardownNotify(context.Background(), TeardownNotice{SubmissionID: "sub-1", ProviderUsername: "bob", Kind: TeardownTokenNeeded, Message: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/p3dx/internal/fl/teardown-notify" || gotAuth != "Bearer svc" {
		t.Fatalf("path %q auth %q", gotPath, gotAuth)
	}
	if gotBody != `{"submission_id":"sub-1","provider_username":"bob","kind":"token_needed","message":"m"}` {
		t.Fatalf("body %s", gotBody)
	}
	if err := c.TeardownNotify(context.Background(), TeardownNotice{SubmissionID: "boom", Kind: TeardownSessionDone}); err == nil {
		t.Fatal("want error on 500")
	}
}
