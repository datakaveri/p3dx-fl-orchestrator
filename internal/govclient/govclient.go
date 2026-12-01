// Package govclient reads what the orchestrator needs from gov_layer's
// contract API, authenticated with the orchestrator's Keycloak
// service-account token (the same token /fl-output takes), including the
// contract check behind every gateway certificate (GatewayAuthorization).
package govclient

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

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
)

// TokenFunc returns the orchestrator's service-account access token
// (keycloak.TokenSource.Token).
type TokenFunc func() (string, error)

// FLRunConfig is the signed contract's "fl_config" block: the
// training knobs the parties agreed on for this session.
type FLRunConfig struct {
	NumRounds    int     `json:"num_rounds"`
	LocalEpochs  int     `json:"local_epochs"`
	LearningRate float64 `json:"learning_rate"`
	BatchSize    int     `json:"batch_size"`
}

// Client talks to gov_layer at BaseURL (e.g. http://localhost:8083/api/v1).
type Client struct {
	baseURL string
	// rootURL is gov_layer's server root (no /api/v1), where its /p3dx/internal
	// routes live; see SetRootURL.
	rootURL string
	token   TokenFunc
	http    *http.Client
}

func New(baseURL string, token TokenFunc) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		rootURL: strings.TrimSuffix(strings.TrimRight(baseURL, "/"), "/api/v1"),
		token:   token,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

// SetRootURL sets gov_layer's server root (AAA_URL, no /api/v1), where the
// /p3dx/internal routes are mounted. Defaults to the base URL minus /api/v1.
func (c *Client) SetRootURL(root string) {
	if root = strings.TrimRight(root, "/"); root != "" {
		c.rootURL = root
	}
}

// ErrNoContract: gov_layer has no contract for the submission (404).
var ErrNoContract = errors.New("gov_layer has no contract for this submission")

// Parties are the contract's signing parties, as far as authorization
// needs them: UserName is the session's output owner
// (parties.compute_user.name), DataProviders the data providers' usernames
// (parties.data_providers[].prov_name; their "id" is the Keycloak sub).
type Parties struct {
	UserName      string
	DataProviders []string
}

// IsOwner reports whether username is the contract's output owner.
func (p *Parties) IsOwner(username string) bool {
	return username != "" && strings.EqualFold(p.UserName, username)
}

// IsDataProvider reports whether username is one of the contract's data providers.
func (p *Parties) IsDataProvider(username string) bool {
	if username == "" {
		return false
	}
	for _, d := range p.DataProviders {
		if strings.EqualFold(d, username) {
			return true
		}
	}
	return false
}

type contractBody struct {
	Status   string `json:"status"`
	Contract *struct {
		ContractID string `json:"contract_id"`
		ProjectID  string `json:"project_id"`
		JobID      string `json:"job_id"`
		Technique  string `json:"technique"`
		SessionID  string `json:"session_id"`
		Validity   struct {
			ValidUntil time.Time `json:"valid_until"`
		} `json:"validity"`
		Parties struct {
			ComputeUser struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"compute_user"`
			DataProviders []struct {
				ID   string `json:"id"`
				Name string `json:"prov_name"`
			} `json:"data_providers"`
		} `json:"parties"`
	} `json:"contract"`
}

func (c *Client) fetchContract(ctx context.Context, submissionID string) (*contractBody, error) {
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/contract/"+url.PathEscape(submissionID), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gov_layer contract: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w (submission %s)", ErrNoContract, submissionID)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gov_layer contract returned %d", resp.StatusCode)
	}
	var body contractBody
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("gov_layer contract: %w", err)
	}
	if body.Status != "SUCCESS" || body.Contract == nil {
		return nil, fmt.Errorf("gov_layer contract: unexpected response (status %q)", body.Status)
	}
	return &body, nil
}

// ContractParties returns the latest contract's parties for the submission.
// A missing contract wraps ErrNoContract; any other error means gov_layer
// could not be read.
func (c *Client) ContractParties(ctx context.Context, submissionID string) (*Parties, error) {
	body, err := c.fetchContract(ctx, submissionID)
	if err != nil {
		return nil, err
	}
	p := &Parties{UserName: body.Contract.Parties.ComputeUser.Name}
	if p.UserName == "" {
		p.UserName = body.Contract.Parties.ComputeUser.ID
	}
	for _, d := range body.Contract.Parties.DataProviders {
		if d.Name != "" {
			p.DataProviders = append(p.DataProviders, d.Name)
		}
	}
	return p, nil
}

// Contract is the part of a signed contract the session pinning acts on.
type Contract struct {
	ProjectID  string       `json:"project_id"`
	ContractID string       `json:"contract_id"`
	SessionID  string       `json:"session_id"`
	FLConfig   *FLRunConfig `json:"fl_config"` // nil when the contract has none
}

// ContractByProject returns the contract stored for one project
// (GET /contracts/by-project/{projectID}) — the exact contract a session's
// gateway certificate was issued for, never "the submission's latest", which
// a restart can replace. A missing contract (404) is an error.
func (c *Client) ContractByProject(ctx context.Context, projectID string) (*Contract, error) {
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/contracts/by-project/"+url.PathEscape(projectID), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gov_layer contract: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("gov_layer has no contract for project %s", projectID)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gov_layer contract returned %d", resp.StatusCode)
	}
	var body struct {
		Status   string    `json:"status"`
		Contract *Contract `json:"contract"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("gov_layer contract: %w", err)
	}
	if body.Status != "SUCCESS" || body.Contract == nil {
		return nil, fmt.Errorf("gov_layer contract: unexpected response (status %q)", body.Status)
	}
	return body.Contract, nil
}

// Errors GatewayAuthorization wraps when gov_layer does not vouch for a
// session's contract.
var (
	ErrContractNotFL     = errors.New("contract is not an FL contract")
	ErrContractNotSigned = errors.New("contract is not signed by the governance layer and every data provider")
	ErrContractExpired   = errors.New("contract has expired")
)

// GatewayAuthorization is the check behind every gateway certificate the
// orchestrator's CA issues. It loads the submission's latest contract
// (GET /contract/{submissionID}) and asks gov_layer whether that exact
// contract is fully signed (GET /contracts/{contractID}/signatures, which
// re-verifies every signature and also checks the contract is final and no
// provider's consent has expired). The contract must also be an FL contract
// that has not reached its valid_until. A missing contract wraps
// ErrNoContract.
func (c *Client) GatewayAuthorization(ctx context.Context, submissionID string, now time.Time) (*gatewayca.Authorization, error) {
	body, err := c.fetchContract(ctx, submissionID)
	if err != nil {
		return nil, err
	}
	k := body.Contract
	if k.ContractID == "" {
		return nil, fmt.Errorf("gov_layer contract for submission %s has no contract_id", submissionID)
	}
	if k.Technique != "FL" {
		return nil, fmt.Errorf("%w (contract %s, technique %q)", ErrContractNotFL, k.ContractID, k.Technique)
	}
	matching, err := c.signaturesMatch(ctx, k.ContractID)
	if err != nil {
		return nil, err
	}
	if !matching {
		return nil, fmt.Errorf("%w (contract %s)", ErrContractNotSigned, k.ContractID)
	}
	if !now.Before(k.Validity.ValidUntil) {
		return nil, fmt.Errorf("%w (contract %s expired at %s)", ErrContractExpired, k.ContractID,
			k.Validity.ValidUntil.UTC().Format(time.RFC3339))
	}
	a := &gatewayca.Authorization{
		ContractID: k.ContractID, ProjectID: k.ProjectID, JobID: k.JobID,
		SubmissionID: k.SessionID, ValidUntil: k.Validity.ValidUntil,
		Parties: make([]gatewayca.Party, 0, len(k.Parties.DataProviders)),
	}
	if a.SubmissionID == "" {
		a.SubmissionID = submissionID
	}
	for _, p := range k.Parties.DataProviders {
		a.Parties = append(a.Parties, gatewayca.Party{ID: p.ID, Name: p.Name})
	}
	return a, nil
}

// signaturesMatch reports gov_layer's GET /contracts/{contractID}/signatures
// verdict: true only for {"signatures": "matching"}.
func (c *Client) signaturesMatch(ctx context.Context, contractID string) (bool, error) {
	tok, err := c.token()
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/contracts/"+url.PathEscape(contractID)+"/signatures", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.http.Do(req)
	if err != nil {
		return false, fmt.Errorf("gov_layer contract signatures: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("gov_layer contract signatures returned %d", resp.StatusCode)
	}
	var body struct {
		Signatures string `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return false, fmt.Errorf("gov_layer contract signatures: %w", err)
	}
	return body.Signatures == "matching", nil
}

// ErrAzureAccessNotFound: gov_layer holds no Azure access for this provider
// and submission (404 AZURE_ACCESS_NOT_FOUND: no contract, not a party, or
// the provider never submitted it).
var ErrAzureAccessNotFound = errors.New("gov_layer has no Azure access for this provider")

// AzureAccess is what an FL data provider submitted at contract signing for
// their client VM: a short-lived ARM access token (its subscription and
// resource group are discovered from the token, see internal/azuretarget).
// AccessToken is a bearer secret — never log it or print the struct.
type AzureAccess struct {
	TenantID    string
	VMSize      string
	AccessToken string
	ExpiresAt   time.Time // zero when gov_layer did not report one
}

// String keeps the token out of any accidental %v / %+v.
func (a AzureAccess) String() string {
	return fmt.Sprintf("AzureAccess{tenant %s, vm size %s, token <redacted>}", a.TenantID, a.VMSize)
}

// AzureAccess fetches one provider's stored Azure access for a submission
// (GET {root}/p3dx/internal/fl/azure-access/{submissionID}?provider=<username>,
// service token). A 404 wraps ErrAzureAccessNotFound.
func (c *Client) AzureAccess(ctx context.Context, submissionID, providerUsername string) (*AzureAccess, error) {
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	u := c.rootURL + "/p3dx/internal/fl/azure-access/" + url.PathEscape(submissionID) +
		"?provider=" + url.QueryEscape(providerUsername)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gov_layer azure access: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w (submission %s, provider %s)", ErrAzureAccessNotFound, submissionID, providerUsername)
	}
	if resp.StatusCode != http.StatusOK {
		// The error body never carries the token; still, only its error code is kept.
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return nil, fmt.Errorf("gov_layer azure access returned %d %s", resp.StatusCode, e.Error)
	}
	var body struct {
		Status      string `json:"status"`
		TenantID    string `json:"tenant_id"`
		VMSize      string `json:"vm_size"`
		AccessToken string `json:"access_token"`
		ExpiresAt   string `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, errors.New("gov_layer azure access: malformed response")
	}
	if body.Status != "SUCCESS" || body.AccessToken == "" {
		return nil, fmt.Errorf("gov_layer azure access: unexpected response (status %q)", body.Status)
	}
	a := &AzureAccess{TenantID: body.TenantID, VMSize: body.VMSize, AccessToken: body.AccessToken}
	if body.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, body.ExpiresAt); err == nil {
			a.ExpiresAt = t
		}
	}
	return a, nil
}

// Teardown notice kinds (POST /p3dx/internal/fl/teardown-notify).
const (
	TeardownTokenNeeded   = "token_needed"   // a provider must paste a fresh ARM token
	TeardownDone          = "done"           // a provider's client VM is deleted
	TeardownFailed        = "failed"         // a provider's client VM could not be deleted
	TeardownSessionDone   = "session_done"   // every VM of the session is deleted (to the output owner)
	TeardownSessionFailed = "session_failed" // the server VM could not be deleted (to the output owner)
)

// TeardownNotice tells gov_layer about a submission's VM teardown, so it can
// notify the provider (ProviderUsername) or, for the session_* kinds
// (ProviderUsername ""), the session's output owner.
type TeardownNotice struct {
	SubmissionID     string `json:"submission_id"`
	ProviderUsername string `json:"provider_username"`
	Kind             string `json:"kind"`
	Message          string `json:"message"`
}

// TeardownNotify posts a TeardownNotice to gov_layer
// ({root}/p3dx/internal/fl/teardown-notify, service token).
func (c *Client) TeardownNotify(ctx context.Context, n TeardownNotice) error {
	tok, err := c.token()
	if err != nil {
		return err
	}
	body, err := json.Marshal(n)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.rootURL+"/p3dx/internal/fl/teardown-notify", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("gov_layer teardown notify: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("gov_layer teardown notify returned %d", resp.StatusCode)
	}
	return nil
}
