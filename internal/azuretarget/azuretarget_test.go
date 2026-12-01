package azuretarget

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscover(t *testing.T) {
	const sub = "22222222-2222-2222-2222-222222222222"
	for _, tc := range []struct {
		name    string
		routes  map[string]string // path -> body ("" = 404)
		want    *Target
		wantErr error
		errPart string
	}{
		{name: "one of each", routes: map[string]string{
			"/subscriptions": `{"value":[{"subscriptionId":"` + sub + `"}]}`,
			"/subscriptions/" + sub + "/resourcegroups":       `{"value":[{"name":"rg-fl"}]}`,
			"/subscriptions/" + sub + "/resourceGroups/rg-fl": `{"name":"rg-fl","location":"centralindia"}`,
		}, want: &Target{SubscriptionID: sub, ResourceGroup: "rg-fl", Location: "centralindia"}},
		{name: "no subscription", routes: map[string]string{"/subscriptions": `{"value":[]}`}, wantErr: ErrNotFound, errPart: "any subscription"},
		{name: "two subscriptions", routes: map[string]string{"/subscriptions": `{"value":[{"subscriptionId":"a","displayName":"Dev"},{"subscriptionId":"b"}]}`},
			wantErr: ErrAmbiguous, errPart: "a (Dev), b"},
		{name: "no rg", routes: map[string]string{
			"/subscriptions": `{"value":[{"subscriptionId":"` + sub + `"}]}`,
			"/subscriptions/" + sub + "/resourcegroups": `{"value":[]}`,
		}, wantErr: ErrNotFound, errPart: "any resource group"},
		{name: "two rgs", routes: map[string]string{
			"/subscriptions": `{"value":[{"subscriptionId":"` + sub + `"}]}`,
			"/subscriptions/" + sub + "/resourcegroups": `{"value":[{"name":"rg-a"},{"name":"rg-b"}]}`,
		}, wantErr: ErrAmbiguous, errPart: "rg-a, rg-b"},
		{name: "unauthorized", routes: map[string]string{}, errPart: "401 InvalidAuthenticationToken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer tok.en.x" || r.URL.Query().Get("api-version") == "" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				body, ok := tc.routes[r.URL.Path]
				if !ok {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":{"code":"InvalidAuthenticationToken","message":"bad"}}`))
					return
				}
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
			got, err := c.Discover(context.Background(), "tok.en.x")
			if tc.want != nil {
				if err != nil || *got != *tc.want {
					t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("want error, got %+v", got)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil && !strings.HasPrefix(err.Error(), tc.wantErr.Error()+":") {
				t.Errorf("err %q must start with %s:", err, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.errPart) {
				t.Errorf("err %q, want it to mention %q", err, tc.errPart)
			}
			if strings.Contains(err.Error(), "tok.en.x") {
				t.Error("token in error")
			}
		})
	}
}

func TestDiscoverFollowsNextLink(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/subscriptions" && r.URL.Query().Get("page") == "":
			_, _ = w.Write([]byte(`{"value":[],"nextLink":"` + srv.URL + `/subscriptions?api-version=x&page=2"}`))
		case r.URL.Path == "/subscriptions":
			_, _ = w.Write([]byte(`{"value":[{"subscriptionId":"s"}]}`))
		case r.URL.Path == "/subscriptions/s/resourcegroups":
			_, _ = w.Write([]byte(`{"value":[{"name":"rg"}],"nextLink":"https://evil.example/steal"}`))
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	_, err := c.Discover(context.Background(), "t")
	if err == nil || !strings.Contains(err.Error(), "unexpected nextLink host") {
		t.Fatalf("want the foreign nextLink refused (after page 2 found the subscription), got %v", err)
	}
}

func TestClientCredentialsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.URL.Path != "/tenant-1/oauth2/v2.0/token" || r.Form.Get("grant_type") != "client_credentials" ||
			r.Form.Get("client_id") != "app" || r.Form.Get("scope") != "https://management.azure.com/.default" {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		if r.Form.Get("client_secret") != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer"}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: DefaultBaseURL, LoginURL: srv.URL, HTTP: srv.Client()}
	tok, err := c.ClientCredentialsToken(context.Background(), "tenant-1", "app", "s3cret")
	if err != nil || tok != "tok" {
		t.Fatalf("got %q, %v", tok, err)
	}
	_, err = c.ClientCredentialsToken(context.Background(), "tenant-1", "app", "wrong")
	if err == nil || !strings.Contains(err.Error(), "invalid_client") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("bad secret error = %v", err)
	}
}
