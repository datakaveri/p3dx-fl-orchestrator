// Package provisioning orchestrates the creation of an FL session's VMs.
// Creating them (terraform, every Azure credential) is p3dx-infra-manager's
// job, reached through internal/infraclient; this package owns what is FL's:
// the VM naming, the run's SSH keypair, the progress panel, and the gateway
// steps that follow once a VM is up (internal/postapply).
//
// Ported from p3dx-aaa/src/services/vmAutoProvision.service.js.
package provisioning

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postapply"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmcred"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// Infra is the infra manager side of a run (*infraclient.Client).
type Infra interface {
	Health(ctx context.Context) (*infraclient.Health, error)
	CreateDeployment(ctx context.Context, req infraclient.CreateRequest) (infraJobID string, alreadyRunning bool, err error)
	Wait(ctx context.Context, infraJobID string, onEvent func(infraclient.Event)) (*infraclient.Job, error)
}

// Provisioner runs VM provisioning and reports progress through a
// vmsession.Store (the same one the SSE stream and /events endpoint read
// from) and a flauto.Manager (so the owner/provider VM registration chains
// into the post-provisioning FL auto-start).
type Provisioner struct {
	cfg   *config.Config
	store *vmsession.Store
	flow  *flauto.Manager
	creds *vmcred.Store
	post  *postapply.Runner
	infra Infra

	activeRunKeys sync.Map // runKey -> struct{}

	mu          sync.Mutex
	privateKeys map[string]string // provisioning token -> PEM text, cleared on first download
}

// New returns a Provisioner that creates VMs through infra.
func New(cfg *config.Config, store *vmsession.Store, flow *flauto.Manager, creds *vmcred.Store, post *postapply.Runner, infra Infra) *Provisioner {
	return &Provisioner{
		cfg: cfg, store: store, flow: flow, creds: creds, post: post, infra: infra,
		privateKeys: make(map[string]string),
	}
}

// eventLogger appends a run's progress to the session store and logs it, so
// a run can be traced without inspecting processes directly.
type eventLogger struct {
	p        *Provisioner
	token    string
	username string
}

func (e *eventLogger) emit(step, command, status, message string) {
	e.p.store.AppendEvent(e.token, step, command, status, message)
	extra := ""
	if message != "" {
		extra = fmt.Sprintf(" (%s)", message)
	}
	fmt.Printf("[vm-auto-provision] %s: %s — %s%s\n", e.username, step, status, extra)
}

// RunAutoProvisionInput bundles the parameters of one provisioning run.
type RunAutoProvisionInput struct {
	Token        string
	Username     string
	Role         string // "user" | "data-provider"
	RunKey       string // identifies this caller's own instance; guards against a duplicate spawn of the *same* run
	JobID        string // ties this VM run to an FL job, if any
	CredentialID string // data-provider: the claimed VM credential to deliver

	// Group is what the infra manager files the VM and the provider's token
	// under (default: JobID).
	Group string
	// OnJob is told the infra manager's job id, so the caller can wait for
	// the VM creation even after this run is gone.
	OnJob func(infraJobID string)
	// Ctx bounds the infra manager calls (default: none).
	Ctx context.Context
}

// RunAutoProvision creates one VM through the infra manager and runs the
// gateway steps on it. Meant to be called in a goroutine — it blocks until
// the run finishes or fails, emitting events throughout to p.store. Failures
// are logged and returned: the caller tells the panels in plain words.
func (p *Provisioner) RunAutoProvision(in RunAutoProvisionInput) error {
	if _, loaded := p.activeRunKeys.LoadOrStore(in.RunKey, struct{}{}); loaded {
		return errors.New("a provisioning run for this VM is already in progress")
	}
	defer p.activeRunKeys.Delete(in.RunKey)
	// Whatever happens below, a VM credential claimed for this run never
	// outlives it in memory (Drop is a no-op once it has been delivered).
	if in.CredentialID != "" {
		defer p.creds.Drop(in.CredentialID)
	}

	if in.Role == "data-provider" && in.JobID != "" {
		p.flow.RegisterProviderToken(in.JobID, in.Token)
	}

	ev := &eventLogger{p: p, token: in.Token, username: in.Username}
	fail := func(err error) error {
		log.Printf("[vm-auto-provision] %s: provisioning failed: %v", in.Username, err)
		return err
	}
	ctx := in.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	// The VM is named after the job (see VMName); its other resources
	// and state also carry the role and instance key so a job's VMs
	// never collide.
	name := VMName(in.JobID)

	health, err := p.infra.Health(ctx)
	if err != nil {
		return fail(err)
	}
	mode := ""
	if health.DryRun {
		mode = " in dry-run mode"
	}
	ev.emit("Starting", "", "running", fmt.Sprintf(`Provisioning VM "%s" for %s (%s)%s.`, name, in.Username, in.Role, mode))

	if err := os.MkdirAll(p.cfg.TempDir(), 0o700); err != nil {
		return fail(err)
	}
	workDir, err := os.MkdirTemp(p.cfg.TempDir(), "p3dx-vm-")
	if err != nil {
		return fail(err)
	}
	keyPath := filepath.Join(workDir, "id_ed25519")
	// Once the VM may exist, a failed run leaves this run's public key as its
	// only admin key: keep the private key (once) so the owner can still
	// download it. Before that point no key is offered. Then wipe the temp dir.
	vmMayExist := false
	defer func() {
		if vmMayExist {
			p.stashPrivateKey(in.Token, keyPath, false)
		}
		_ = os.RemoveAll(workDir)
	}()

	ev.emit("SSH key", "", "running", "Generating a fresh SSH keypair for this VM")
	if err := generateKey(keyPath, "p3dx-flo-"+name); err != nil {
		return fail(err)
	}
	ev.emit("SSH key", "", "ok", "")
	req, err := newCreateRequest(in, name, keyPath)
	if err != nil {
		return fail(err)
	}

	infraJobID, alreadyRunning, err := p.infra.CreateDeployment(ctx, req)
	if err != nil {
		return fail(err)
	}
	if in.OnJob != nil {
		in.OnJob(infraJobID)
	}
	if alreadyRunning {
		// That job carries another run's SSH key, not ours.
		return fail(errors.New("a VM creation for this session is already running; wait for it to finish and retry"))
	}
	job, err := p.infra.Wait(ctx, infraJobID, func(e infraclient.Event) {
		if e.Step == "Creating VM" {
			vmMayExist = true
		}
		// Its error text (codes, settings' names) is for the log only.
		if e.Status == "error" {
			log.Printf("[vm-auto-provision] %s: %s: %s", in.Username, e.Step, e.Message)
			return
		}
		ev.emit(e.Step, e.Command, e.Status, e.Message)
	})
	if err != nil {
		vmMayExist = vmMayExist || !failedBeforeVM(err)
		return fail(err)
	}
	vmMayExist = true
	out := job.Outputs

	// Flotilla join gateway: secure the server VM's gateway / connect the
	// client VM to its own session's gateway. Secrets travel over SSH stdin
	// only (see internal/postapply), never through the infra manager.
	if in.JobID != "" && out.PublicIP != "" {
		// The session may have been stopped while the VM was being created.
		if p.flow.Aborted(in.JobID) {
			return fail(flauto.ErrAborted)
		}
		target := postapply.SSHTarget{Host: out.PublicIP, User: p.cfg.SSHUser, Port: p.cfg.SSHPort,
			KeyPath: keyPath, KnownHosts: filepath.Join(workDir, "known_hosts"), Ctx: p.flow.Context(in.JobID)}
		if err := p.runPostApply(in, target, out.PublicIP, ev); err != nil {
			return fail(err)
		}
	}
	p.stashPrivateKey(in.Token, keyPath, true)

	msg := fmt.Sprintf(`VM "%s" created.`, orDefault(out.VMName, name))
	if out.SSHCommand != "" {
		msg += fmt.Sprintf(" Connect: %s", out.SSHCommand)
	}
	msg += " Download your SSH key below."
	ev.emit("Creating VM", "", "done", msg)
	return nil
}

// preVMCodes are the infra manager failures that happen before terraform
// could have created anything.
var preVMCodes = map[string]bool{
	"AZURE_SERVER_NOT_CONFIGURED": true, "AZURE_ACCESS_MISSING": true, "AZURE_TOKEN_EXPIRED": true,
	"AZURE_TARGET_NOT_FOUND": true, "AZURE_TARGET_AMBIGUOUS": true, "AZ_SHIM_MISSING": true,
	"DRY_RUN_NO_VM": true,
}

// failedBeforeVM reports whether err is an infra manager failure that
// precedes any VM creation.
func failedBeforeVM(err error) bool {
	var ie *infraclient.Error
	return errors.As(err, &ie) && preVMCodes[ie.Code]
}

// newCreateRequest is the infra manager request for one run, with the
// keypair generated at keyPath.
func newCreateRequest(in RunAutoProvisionInput, name, keyPath string) (infraclient.CreateRequest, error) {
	priv, err := os.ReadFile(keyPath)
	if err != nil {
		return infraclient.CreateRequest{}, err
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		return infraclient.CreateRequest{}, err
	}
	group := in.Group
	if group == "" {
		group = in.JobID
	}
	return infraclient.CreateRequest{
		Workload: Workload, Group: group, Name: name, Role: in.Role, Owner: in.Username,
		InstanceKey:  InstanceKey(in.Role, in.Username),
		SSHPublicKey: strings.TrimSpace(string(pub)), SSHPrivateKey: string(priv),
	}, nil
}

// generateKey writes a passphrase-less ed25519 keypair to path and path.pub.
func generateKey(path, comment string) error {
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", path, "-C", comment).CombinedOutput(); err != nil {
		return fmt.Errorf("ssh-keygen: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// stashPrivateKey keeps the run's private key in memory for its one-time
// download (TakePrivateKey). Without overwrite an already stashed key wins.
func (p *Provisioner) stashPrivateKey(token, keyPath string, overwrite bool) {
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, has := p.privateKeys[token]; has && !overwrite {
		return
	}
	p.privateKeys[token] = string(key)
}

// runPostApply runs the gateway steps that follow VM creation for an FL
// job's VM. For the server VM it secures the gateway and only then
// announces the VM to flauto; for a client VM it waits for this job's
// own server VM and delivers the provider's VM credential.
func (p *Provisioner) runPostApply(in RunAutoProvisionInput, target postapply.SSHTarget, ip string, ev *eventLogger) error {
	emit := func(step, status, msg string) { ev.emit(step, "", status, msg) }
	switch in.Role {
	case "user":
		cert, err := p.post.SecureGateway(target, ip, in.JobID, emit)
		if err != nil {
			return err
		}
		if err := p.flow.SetGatewayCA(in.JobID, cert.CAPEM,
			flauto.ContractPin{ContractID: cert.ContractID}); err != nil {
			return err
		}
		// Keep this server VM's SSH key past the run's temp dir, so the FL
		// output (final model) can be fetched from it after the session.
		if err := p.flow.SaveOwnerAccess(in.JobID, ip, target.KeyPath, target.KnownHosts); err != nil {
			log.Printf("[vm-provisioning] job %s: could not keep the server VM's SSH key for output collection: %v", in.JobID, err)
		}
		p.flow.RegisterOwnerVM(in.JobID, ip, in.Token)
		return nil
	case "data-provider":
		if in.CredentialID == "" {
			return fmt.Errorf("no VM credential for this client VM — authorize the VM first")
		}
		emit("Waiting for server VM", "running", "Waiting for this session's server VM and gateway")
		ownerIP, caPEM, err := p.flow.WaitOwnerIP(in.JobID, p.cfg.OwnerWaitTimeout)
		if err != nil {
			p.creds.Drop(in.CredentialID)
			return err
		}
		emit("Waiting for server VM", "ok", "Session gateway at "+ownerIP)
		token, err := p.creds.Take(in.CredentialID)
		if err != nil {
			return err
		}
		return p.post.DeliverClient(target, postapply.ClientInput{
			JobID: in.JobID, CredentialID: in.CredentialID, Token: token,
			SelfIP: ip, GatewayHost: ownerIP, CAPEM: caPEM,
		}, emit)
	}
	return nil
}

// TakePrivateKey is a one-time retrieval of the SSH private key generated for
// one auto-created VM run, identified by its provisioning token — cleared
// from memory as soon as it's downloaded.
func (p *Provisioner) TakePrivateKey(token string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key, ok := p.privateKeys[token]
	if ok {
		delete(p.privateKeys, token)
	}
	return key, ok
}

func orDefault(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}
