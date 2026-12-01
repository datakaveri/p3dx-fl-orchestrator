// Package azuretarget finds where a data provider's client VM goes from
// their ARM access token alone: the one subscription and the one resource
// group the token can see, and that resource group's location (mirrors
// azure-setup/token-vm-test/token-vm-test.sh). The token is a bearer secret:
// it is only ever sent to ARM, never logged or put in an error.
package azuretarget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultBaseURL is Azure Resource Manager (public cloud).
const DefaultBaseURL = "https://management.azure.com"

// DefaultLoginURL is Microsoft Entra ID (public cloud).
const DefaultLoginURL = "https://login.microsoftonline.com"

const (
	subscriptionsAPI  = "2022-12-01"
	resourceGroupsAPI = "2021-04-01"
	maxPages          = 20
)

var (
	// ErrNotFound: the token sees no subscription or no resource group.
	ErrNotFound = errors.New("AZURE_TARGET_NOT_FOUND")
	// ErrAmbiguous: the token sees more than one subscription or resource group.
	ErrAmbiguous = errors.New("AZURE_TARGET_AMBIGUOUS")
)

// Target is where the client VM is created.
type Target struct {
	SubscriptionID string
	ResourceGroup  string
	Location       string
}

// Client queries ARM (and Entra ID for ClientCredentialsToken). BaseURL,
// LoginURL and HTTP are overridable for tests.
type Client struct {
	BaseURL  string
	LoginURL string
	HTTP     *http.Client
}

// New returns a Client for public-cloud ARM.
func New() *Client {
	return &Client{BaseURL: DefaultBaseURL, LoginURL: DefaultLoginURL, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// ClientCredentialsToken gets an ARM access token for an Entra app from its
// client id and secret (the same call as step 5 of the Azure setup guide).
// Neither the secret nor the token is ever put in an error.
func (c *Client) ClientCredentialsToken(ctx context.Context, tenantID, clientID, clientSecret string) (string, error) {
	login := strings.TrimRight(c.LoginURL, "/")
	if login == "" {
		login = DefaultLoginURL
	}
	form := url.Values{
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"scope":         {strings.TrimRight(c.BaseURL, "/") + "/.default"},
		"grant_type":    {"client_credentials"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		login+"/"+url.PathEscape(tenantID)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("Azure sign-in for the platform app: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var body struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	_ = json.Unmarshal(raw, &body)
	if resp.StatusCode != http.StatusOK || body.AccessToken == "" {
		return "", fmt.Errorf("Azure sign-in for the platform app failed (%d %s) — check AZURE_SERVER_CLIENT_ID / _SECRET / _TENANT_ID", resp.StatusCode, body.Error)
	}
	return body.AccessToken, nil
}

// Subscriptions lists the subscription ids the token can see, each as
// "<id>" plus " (<display name>)" in names.
func (c *Client) Subscriptions(ctx context.Context, token string) (ids, names []string, err error) {
	var subs []struct {
		SubscriptionID string `json:"subscriptionId"`
		DisplayName    string `json:"displayName"`
	}
	if err := c.list(ctx, token, strings.TrimRight(c.BaseURL, "/")+"/subscriptions?api-version="+subscriptionsAPI, "subscriptions", &subs); err != nil {
		return nil, nil, err
	}
	for _, s := range subs {
		ids = append(ids, s.SubscriptionID)
		n := s.SubscriptionID
		if s.DisplayName != "" {
			n += " (" + s.DisplayName + ")"
		}
		names = append(names, n)
	}
	return ids, names, nil
}

// Discover lists the subscriptions and then the resource groups the token
// can see; exactly one of each is required (ErrNotFound / ErrAmbiguous
// otherwise), and the resource group is read for its location.
func (c *Client) Discover(ctx context.Context, token string) (*Target, error) {

	subs, names, err := c.Subscriptions(ctx, token)
	if err != nil {
		return nil, err
	}
	switch len(subs) {
	case 0:
		return nil, fmt.Errorf("%w: your Azure token can't see any subscription — check the role assignment on your resource group", ErrNotFound)
	case 1:
	default:
		return nil, fmt.Errorf("%w: your Azure token can see %d subscriptions (%s) — limit its role assignment to the one resource group for the FL VM",
			ErrAmbiguous, len(subs), strings.Join(names, ", "))
	}
	return c.InSubscription(ctx, token, subs[0])
}

// InSubscription finds the one resource group the token can see in sub and
// reads its location (ErrNotFound / ErrAmbiguous otherwise).
func (c *Client) InSubscription(ctx context.Context, token, sub string) (*Target, error) {
	subPath := strings.TrimRight(c.BaseURL, "/") + "/subscriptions/" + url.PathEscape(sub)
	var rgs []struct {
		Name string `json:"name"`
	}
	if err := c.list(ctx, token, subPath+"/resourcegroups?api-version="+resourceGroupsAPI, "resource groups", &rgs); err != nil {
		return nil, err
	}
	switch len(rgs) {
	case 0:
		return nil, fmt.Errorf("%w: your Azure token can't see any resource group in subscription %s — check the role assignment on your resource group", ErrNotFound, sub)
	case 1:
	default:
		names := make([]string, len(rgs))
		for i, r := range rgs {
			names[i] = r.Name
		}
		return nil, fmt.Errorf("%w: your Azure token can see %d resource groups (%s) — limit its role assignment to the one resource group for the FL VM",
			ErrAmbiguous, len(rgs), strings.Join(names, ", "))
	}
	rg := rgs[0].Name

	var group struct {
		Location string `json:"location"`
	}
	if err := c.get(ctx, token, subPath+"/resourceGroups/"+url.PathEscape(rg)+"?api-version="+resourceGroupsAPI, "resource group "+rg, &group); err != nil {
		return nil, err
	}
	if group.Location == "" {
		return nil, fmt.Errorf("Azure resource group %s has no location", rg)
	}
	return &Target{SubscriptionID: sub, ResourceGroup: rg, Location: group.Location}, nil
}

// list GETs an ARM list endpoint, following nextLink, and appends every
// page's value[] to out (a pointer to a slice).
func (c *Client) list(ctx context.Context, token, u, what string, out any) error {
	base := strings.TrimRight(c.BaseURL, "/") + "/"
	var all []json.RawMessage
	for page := 0; u != "" && page < maxPages; page++ {
		var body struct {
			Value    []json.RawMessage `json:"value"`
			NextLink string            `json:"nextLink"`
		}
		if err := c.get(ctx, token, u, what, &body); err != nil {
			return err
		}
		all = append(all, body.Value...)
		u = body.NextLink
		// The token only ever goes to ARM itself.
		if u != "" && !strings.HasPrefix(u, base) {
			return fmt.Errorf("Azure: list %s: unexpected nextLink host", what)
		}
	}
	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func (c *Client) get(ctx context.Context, token, u, what string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("Azure: list %s: %w", what, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := e.Error.Code
		if e.Error.Message != "" {
			msg += ": " + e.Error.Message
		}
		return fmt.Errorf("Azure: cannot read %s (%d %s)", what, resp.StatusCode, strings.TrimSpace(msg))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("Azure: %s: malformed response", what)
	}
	return nil
}
