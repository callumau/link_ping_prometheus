package main

import (
	"os"
	"strings"
	"testing"
)

// These tests pin deployment-script invariants that no Go code can express and
// that the audit found broken. They are deliberately textual: the shipped
// Ansible plays and Windows batch scripts are not executed by CI (no SCM, no
// registry, no PowerShell on the Linux runner), and the regressions they guard
// are orderings and template expressions, not behaviour a unit test could
// otherwise reach.

func readDeploymentFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	// actions/checkout on the windows-latest runner leaves core.autocrlf at
	// its default, so these files arrive with CRLF. Normalise before any
	// multi-line assertion; the shipped bytes are LF and CI must not depend
	// on the runner's git configuration.
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func mustContain(t *testing.T, path, body, needle, why string) {
	t.Helper()
	if !strings.Contains(body, needle) {
		t.Errorf("%s: missing %q (%s)", path, needle, why)
	}
}

func mustNotContain(t *testing.T, path, body, needle, why string) {
	t.Helper()
	if strings.Contains(body, needle) {
		t.Errorf("%s: found forbidden %q (%s)", path, needle, why)
	}
}

func indexOf(t *testing.T, path, body, needle string) int {
	t.Helper()
	i := strings.Index(body, needle)
	if i < 0 {
		t.Fatalf("%s: missing %q", path, needle)
	}
	return i
}

// TestWindowsMSIHardening pins the native MSI service/directory hardening:
// the service is installed through the SCM tables (no sc.exe shellout), the
// log directories get explicit SYSTEM/Administrators ACLs through the WiX
// Util extension (no icacls.exe shellout), and the default arguments bind
// metrics to localhost only so a fresh install is not exposed.
func TestWindowsMSIHardening(t *testing.T) {
	path := "installer/windows/wix/link_ping_prometheus.wxs"
	body := readDeploymentFile(t, path)

	for _, needle := range []string{
		"ServiceInstall",
		"ServiceControl",
		`DelayedAutoStart="yes"`,
		"Tcpip",
		"W32Time",
		"127.0.0.1:2112",
		"util:PermissionEx",
	} {
		mustContain(t, path, body, needle, "native MSI hardening must be present")
	}
	for _, forbidden := range []string{"icacls", "sc.exe", "reg.exe"} {
		mustNotContain(t, path, body, forbidden, "the MSI must not shell out to system tools")
	}
}

// TestWindowsInstallerUsesTheSCMEnvironmentValue pins both halves of the
// Windows credential mechanism, which the audit found shipped broken:
//
//   - the SCM reads a REG_MULTI_SZ VALUE named Environment on the service key,
//     not a same-named SUBKEY (a subkey silently delivered nothing: metrics
//     auth stayed off and HMAC was never enabled while the config looked right);
//   - the service key inherits BUILTIN\Users read from ...\Services, so it is
//     protected BEFORE the value is written, and a cleared variable REMOVES its
//     entry so a retired secret does not survive.
func TestWindowsInstallerUsesTheSCMEnvironmentValue(t *testing.T) {
	path := "installer/windows/install-service.bat"
	body := readDeploymentFile(t, path)

	mustContain(t, path, body, "PropertyType MultiString", "the SCM reads a REG_MULTI_SZ value")
	mustContain(t, path, body, "Remove-ItemProperty -Path $k -Name Environment", "cleared credentials must be removed")
	mustContain(t, path, body, "SetSecurityDescriptorSddlForm", "the service key must be protected")
	mustNotContain(t, path, body, `reg add "%ENV_KEY%"`, "a subkey write is ignored by the SCM")
	mustNotContain(t, path, body, `\Environment /v`, "a subkey write is ignored by the SCM")

	acl := indexOf(t, path, body, "SetSecurityDescriptorSddlForm")
	write := indexOf(t, path, body, "New-ItemProperty -Path $k -Name Environment")
	if acl > write {
		t.Errorf("%s: the service key must be protected before the credential value is written", path)
	}

	// A metrics credential the runtime gate rejects must stop the install
	// before the value is written or the service is started.
	mustContain(t, path, body, "metrics basic-auth credentials were entered, but the service arguments include", "refuse credentials without TLS/allow-insecure")
	guard := indexOf(t, path, body, "if not defined METRICS_TRANSPORT_OK")
	startService := indexOf(t, path, body, "=== Starting service ===")
	if guard > startService {
		t.Errorf("%s: the metrics credential guard must run before the service is started", path)
	}
	if guard > write {
		t.Errorf("%s: the metrics credential guard must run before any credential is written", path)
	}
	// The installed bytes are verified against the source after the copy.
	mustContain(t, path, body, "does not match \"%EXE_PATH%\" after the copy", "verify the copied binary")
}

// TestAnsibleReconcilesTheSCMEnvironmentValue pins the play-side mechanism:
// one REG_MULTI_SZ Environment value on the protected service key, entries
// preserved, cleared variables REMOVED from it. The old win_regedit loop wrote
// a subkey the SCM ignores.
func TestAnsibleReconcilesTheSCMEnvironmentValue(t *testing.T) {
	winSvcPath := "deploy/ansible/tasks/windows_service.yml"
	winSvc := readDeploymentFile(t, winSvcPath)
	mustContain(t, winSvcPath, winSvc, "PropertyType MultiString", "the SCM reads a REG_MULTI_SZ value")
	mustContain(t, winSvcPath, winSvc, "$m.Remove($p[0])", "a cleared variable must be removed, not left installed")
	mustContain(t, winSvcPath, winSvc, "SetSecurityDescriptorSddlForm", "the service key must be protected")
	mustNotContain(t, winSvcPath, winSvc, "ansible.windows.win_regedit", "a win_regedit subkey is ignored by the SCM")

	for _, path := range []string{"deploy/ansible/playbook.yml", "deploy/ansible/mesh.yml"} {
		body := readDeploymentFile(t, path)
		mustContain(t, path, body, "tasks/windows_service.yml", "Windows play must include shared SCM service tasks")
		mustNotContain(t, path, body, "ansible.windows.win_regedit", "a win_regedit subkey is ignored by the SCM")
	}
}

// TestAnsibleOwnedFlagGuardRejectsGNUFlags pins the guard bypass: Go accepts
// --name=value, so a one-dash regex let --metrics/--allow/--mode override the
// templated flags after the guardrails had approved the variables.
func TestAnsibleOwnedFlagGuardRejectsGNUFlags(t *testing.T) {
	guardPath := "deploy/ansible/tasks/guardrails.yml"
	guard := readDeploymentFile(t, guardPath)
	mustContain(t, guardPath, guard, `'^--?(`, "both -flag and --flag must be rejected")
	mustContain(t, guardPath, guard, `metrics|mode|allow`, "default owned-flag pattern must cover core flags")
	// The four credential flags are env-delivered only (README:
	// "never as service arguments"), and the mesh play templates
	// -allow-from-targets. A token naming any of them must be rejected
	// before it is rendered: Go keeps the LAST value, so a rendered
	// -echo-secret pins a retired secret and -allow-from-targets=false
	// disables the derived fail-closed allowlist.
	for _, owned := range []string{"echo-secret|", "echo-secret-old", "metrics-user", "metrics-pass", "allow-from-targets"} {
		mustContain(t, guardPath, guard, owned, "owned-flag guard must cover "+owned)
	}
	if strings.Contains(guard, `select('match', '^-(metrics|mode|allow`) || strings.Contains(guard, `select('match', '^-(`) {
		t.Errorf("%s: a one-dash-only owned-flag regex lets --flag tokens through", guardPath)
	}

	pb := readDeploymentFile(t, "deploy/ansible/playbook.yml")
	mustContain(t, "deploy/ansible/playbook.yml", pb, "tasks/guardrails.yml", "playbook must include shared guardrails")

	mesh := readDeploymentFile(t, "deploy/ansible/mesh.yml")
	mustContain(t, "deploy/ansible/mesh.yml", mesh, "tasks/guardrails.yml", "mesh playbook must include shared guardrails")
	mustContain(t, "deploy/ansible/mesh.yml", mesh, "source|targets|targets-reload-interval", "mesh playbook must extend owned flags with mesh-templated flags")
	mustContain(t, "deploy/ansible/mesh.yml", mesh, "log-file", "mesh Windows play must also guard -log-file")
}

// TestAnsibleMetricsGuardrailDoesNotAcceptTLSForAuth pins the exposure fix: TLS
// authenticates the server, not the scraper, so a wildcard listener with no
// credentials must be refused even when a certificate is configured.
func TestAnsibleMetricsGuardrailDoesNotAcceptTLSForAuth(t *testing.T) {
	for _, path := range []string{
		"deploy/ansible/tasks/guardrails.yml",
		"deploy/ansible/playbook.yml",
		"deploy/ansible/mesh.yml",
	} {
		body := readDeploymentFile(t, path)
		mustNotContain(t, path, body, "and not (link_ping_metrics_tls | bool)",
			"TLS must not substitute for Basic auth in the exposure guardrail")
	}
	for _, path := range []string{"deploy/ansible/playbook.yml", "deploy/ansible/mesh.yml"} {
		body := readDeploymentFile(t, path)
		mustContain(t, path, body, "tasks/guardrails.yml", "playbook must include shared guardrails")
	}
}

// TestAnsibleRefusesMetricsCredentialsWithoutTLS pins the pairing guard in
// every play: the binary refuses Basic auth over plaintext, so a play that
// delivers a credential pair without TLS (or an explicit
// -metrics-allow-insecure) would install a service that exits 1 on every
// start. The Windows play is the worst case: -svc=install runs before the
// credentials exist in the environment, so only the play can catch it.
func TestAnsibleRefusesMetricsCredentialsWithoutTLS(t *testing.T) {
	guardPath := "deploy/ansible/tasks/guardrails.yml"
	guard := readDeploymentFile(t, guardPath)
	if got := strings.Count(guard, "Refuse metrics credentials without TLS"); got != 1 {
		t.Errorf("%s: found %d pairing guards, want 1", guardPath, got)
	}
	mustContain(t, guardPath, guard, "link_ping_metrics_allow_insecure | bool",
		"the guard must accept an explicit plaintext opt-in")
	mustContain(t, guardPath, guard, "^--?metrics-allow-insecure(=([Tt][Rr][Uu][Ee]|1|[Tt]))?$",
		"the allow-insecure check must match an affirmative flag token rather than substring")
	mustContain(t, guardPath, guard, "not (link_ping_metrics_auth | bool)", "the guard must key on the credential pair")

	for _, path := range []string{"deploy/ansible/playbook.yml", "deploy/ansible/mesh.yml"} {
		body := readDeploymentFile(t, path)
		if got := strings.Count(body, "tasks/guardrails.yml"); got != 2 {
			t.Errorf("%s: includes tasks/guardrails.yml %d times, want 2 (once per play)", path, got)
		}
	}
}

// TestWindowsInstallerRefusesReparsePoints pins the junction defence: takeown
// and icacls act on the target of a reparse point, so a local user who
// pre-creates the ProgramData container or log directory as a junction could
// have an elevated install seize and rewrite an unrelated directory.
func TestWindowsInstallerRefusesReparsePoints(t *testing.T) {
	body := readDeploymentFile(t, "installer/windows/install-service.bat")
	if got := strings.Count(body, "[IO.FileAttributes]::ReparsePoint"); got < 2 {
		t.Errorf("installer/windows/install-service.bat: %d reparse-point checks, want one per takeown/icacls site", got)
	}
	un := readDeploymentFile(t, "installer/windows/uninstall-service.bat")
	if got := strings.Count(un, "call :RefuseReparse"); got < 2 {
		t.Errorf("installer/windows/uninstall-service.bat: %d reparse-point calls, want one before each recursive delete", got)
	}
	mustContain(t, "installer/windows/uninstall-service.bat", un, "[IO.FileAttributes]::ReparsePoint",
		"the subroutine must actually detect a reparse point")
}

// TestPullScriptHooksPathIsUnpredictable pins the SYSTEM code-execution fix:
// a fixed hooksPath name in a shared temp directory can be planted by another
// local user, and git would execute its hooks as SYSTEM. The path must be
// random and deliberately non-existent.
func TestPullScriptHooksPathIsUnpredictable(t *testing.T) {
	ps := readDeploymentFile(t, "deploy/mesh/pull-config.ps1")
	mustNotContain(t, "deploy/mesh/pull-config.ps1", ps, "'link_ping_no_hooks'",
		"a fixed hooksPath in shared temp can be pre-created by another local user")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "[guid]::NewGuid()", "the hooksPath must be unpredictable")
}

// TestAnsibleOwnsTheWindowsServiceDirectories pins that every directory a
// SYSTEM service or scheduled task writes to or executes from is re-owned
// before use, in both Windows plays.
func TestAnsibleOwnsTheWindowsServiceDirectories(t *testing.T) {
	hdPath := "deploy/ansible/tasks/windows_harden_dir.yml"
	hd := readDeploymentFile(t, hdPath)
	mustContain(t, hdPath, hd, `takeown.exe /f "$d" /a`, "the directory must be re-owned")
	mustContain(t, hdPath, hd, "[System.IO.FileAttributes]::ReparsePoint", "reparse points must be refused")
	mustContain(t, hdPath, hd, `icacls.exe "$d" /inheritance:r`, "inherited ACEs must be dropped")
	mustNotContain(t, hdPath, hd, `takeown.exe /f "$d" /a /d Y`, "takeown /d Y without /r is invalid Windows syntax")

	pb := readDeploymentFile(t, "deploy/ansible/playbook.yml")
	mustContain(t, "deploy/ansible/playbook.yml", pb, "tasks/windows_harden_dir.yml", "playbook must include shared directory hardening")
	mustContain(t, "deploy/ansible/playbook.yml", pb, "link_ping_win_data_dir", "the container needs its own variable")
	mustContain(t, "deploy/ansible/playbook.yml", pb, "link_ping_win_log_dir", "the log directory must be hardened")
	mustContain(t, "deploy/ansible/playbook.yml", pb, `-targets="{{ link_ping_win_targets_path }}"`, "Windows -targets path must be quoted for Program Files spaces")
	mustNotContain(t, "deploy/ansible/playbook.yml", pb, `takeown.exe /f "$d" /a /d Y`, "takeown /d Y without /r is invalid Windows syntax")

	m := readDeploymentFile(t, "deploy/ansible/mesh.yml")
	mustContain(t, "deploy/ansible/mesh.yml", m, "tasks/windows_harden_dir.yml", "mesh playbook must include shared directory hardening")
	mustContain(t, "deploy/ansible/mesh.yml", m, "link_ping_win_data_dir", "the container needs its own variable")
	mustContain(t, "deploy/ansible/mesh.yml", m, "link_ping_win_log_dir", "the log directory must be hardened")
	mustContain(t, "deploy/ansible/mesh.yml", m, "link_ping_win_pull_work", "the pull work directory must be created")
	if strings.Count(m, `takeown.exe /f "$d" /a`) < 2 {
		t.Errorf("deploy/ansible/mesh.yml: pull directory and pull work directory must both be recursively re-owned")
	}
	mustNotContain(t, "deploy/ansible/mesh.yml", m, `takeown.exe /f "$d" /a /d Y`, "non-recursive takeown must not pass /d Y")
}

// TestPullScriptsNeutraliseRepoLocalGitConfig pins the code-execution fix:
// repository-local core.fsmonitor/core.hooksPath run in fetch/reset, and the
// SYSTEM/scheduled pull must not let a checkout configuration choose a program.
func TestPullScriptsNeutraliseRepoLocalGitConfig(t *testing.T) {
	sh := readDeploymentFile(t, "deploy/mesh/pull-config.sh")
	mustContain(t, "deploy/mesh/pull-config.sh", sh, "core.fsmonitor=false", "fsmonitor executes on fetch")
	mustContain(t, "deploy/mesh/pull-config.sh", sh, "core.hooksPath=", "hooks execute on fetch/reset")

	ps := readDeploymentFile(t, "deploy/mesh/pull-config.ps1")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "core.fsmonitor=false", "fsmonitor executes on fetch")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "core.hooksPath=", "hooks execute on fetch/reset")
}

// TestReleaseTestsRunOutsideTheSigningJob pins the release fix: the job that
// holds id-token/contents/packages write must not execute the repository's test
// suite, or ordinary test code can reach the signing identity.
func TestReleaseTestsRunOutsideTheSigningJob(t *testing.T) {
	body := readDeploymentFile(t, ".github/workflows/release.yml")
	mustContain(t, ".github/workflows/release.yml", body, "needs: test", "the release job must depend on a separate test job")
	mustContain(t, ".github/workflows/release.yml", body, "permissions:\n      contents: read", "the test job must be read-only")

	// The release job must not run `go test` after the split.
	release := body[strings.Index(body, "  release:"):]
	if strings.Contains(release, "go test") {
		t.Error(".github/workflows/release.yml: the signing job must not execute the repository's test suite")
	}
}

// TestWindowsGuideRejectsMachineScopeCredentials pins the documentation fix:
// machine-wide variables are readable by every local user and the uninstaller
// does not remove them, so the guide must not offer them as equivalent.
func TestWindowsGuideRejectsMachineScopeCredentials(t *testing.T) {
	body := readDeploymentFile(t, "docs/windows-service.md")
	mustContain(t, "docs/windows-service.md", body, "Do **not** use machine-wide", "machine scope must be explicitly rejected")
	if strings.Contains(body, "machine-wide (System Properties") {
		t.Error("docs/windows-service.md: still presents machine-wide variables as an equivalent delivery path")
	}
}

// TestGitignoreCoversKeyMaterial pins the forward guard. The audit found a
// live targets.json still retrievable from history after it was untracked:
// untracking does not remove the blob, so the ignore list must cover the
// files the binary consumes before they are ever committed.
func TestGitignoreCoversKeyMaterial(t *testing.T) {
	body := readDeploymentFile(t, ".gitignore")
	for _, want := range []string{"targets.json", "dev_push.sh", ".env", "*.key", "*.pem", "*.p12", "*.pfx", "credentials*"} {
		mustContain(t, ".gitignore", body, want, "the forward guard must cover this path")
	}
}

// TestMeshGuideOwnsThePullDirectory pins the documented manual Windows recipe:
// following it with an unmanaged ProgramData container reintroduces the
// SYSTEM-executes-a-user-writable-directory problem that the play now fixes.
func TestMeshGuideOwnsThePullDirectory(t *testing.T) {
	body := readDeploymentFile(t, "docs/mesh-deployment.md")
	mustContain(t, "docs/mesh-deployment.md", body, "takeown.exe /f $data /a", "the manual recipe must take ownership")
	mustContain(t, "docs/mesh-deployment.md", body, "icacls.exe $data /inheritance:r", "the manual recipe must drop inherited ACEs")
}

// TestSecurityDocDocumentsTheWeakModes pins the two operational modes that are
// bounded but real: header-only tag coverage and secret-less allowlist
// authentication.
func TestSecurityDocDocumentsTheWeakModes(t *testing.T) {
	body := readDeploymentFile(t, "docs/security.md")
	mustContain(t, "docs/security.md", body, "v0.7 interop escape hatch", "header coverage must be documented as interop-only")
	mustContain(t, "docs/security.md", body, "targeted\n    \"100% loss\"", "secret-less budget spoofing must be documented")
}

// TestWindowsSigningIsWiredAndInert pins the Authenticode plumbing: GoReleaser
// must sign each Windows binary BEFORE it is archived (signing the zip would
// leave the exe inside unsigned), the hook must be a no-op when no certificate
// is configured (so developer/snapshot builds keep working), and the release
// workflow must gate signing on a repository variable rather than failing every
// release until secrets exist.
func TestWindowsSigningIsWiredAndInert(t *testing.T) {
	gr := readDeploymentFile(t, ".goreleaser.yaml")
	mustContain(t, ".goreleaser.yaml", gr, "sign-windows.sh", "the post-build hook must call the signer")
	mustContain(t, ".goreleaser.yaml", gr, "hooks:", "signing must run before archiving")

	script := readDeploymentFile(t, "installer/windows/sign-windows.sh")
	mustContain(t, "installer/windows/sign-windows.sh", script, "no signing certificate configured", "an unconfigured run must be a no-op")
	mustContain(t, "installer/windows/sign-windows.sh", script, "WINDOWS_SIGN_REQUIRED", "CI must be able to make it fatal")
	mustContain(t, "installer/windows/sign-windows.sh", script, "Number of verified signatures: 1", "the script must verify its own output (exit code alone fails for self-signed)")

	wf := readDeploymentFile(t, ".github/workflows/release.yml")
	mustContain(t, ".github/workflows/release.yml", wf, "vars.WINDOWS_AUTHENTICODE == 'true'", "signing must be opt-in")
	mustContain(t, ".github/workflows/release.yml", wf, "WINDOWS_SIGN_REQUIRED", "the release must fail if signing is enabled but unconfigured")
	mustContain(t, ".github/workflows/release.yml", wf, "OSSL_SHA=", "the signer must be pinned")

	doc := readDeploymentFile(t, "docs/release-signing.md")
	mustContain(t, "docs/release-signing.md", doc, "SignPath Foundation", "the free OSS option must be documented")
	mustContain(t, "docs/release-signing.md", doc, "Azure Artifact Signing", "the managed option must be documented")
}

// TestCodeSigningPolicyIsComplete pins the SignPath Foundation requirements a
// reviewer checks before accepting a project: the exact statement, the three
// named roles, a privacy policy, the "not a hacking tool" clarification, and
// the term "Code signing policy" on the home page.
func TestCodeSigningPolicyIsComplete(t *testing.T) {
	policy := readDeploymentFile(t, "CODE_SIGNING_POLICY.md")
	mustContain(t, "CODE_SIGNING_POLICY.md", policy,
		"Free code signing provided by [SignPath.io](https://about.signpath.io),",
		"the required statement")
	mustContain(t, "CODE_SIGNING_POLICY.md", policy, "certificate by [SignPath Foundation](https://signpath.org)", "the required statement")
	for _, role := range []string{"**Authors**", "**Reviewers**", "**Approvers**"} {
		mustContain(t, "CODE_SIGNING_POLICY.md", policy, role, "SignPath requires named roles")
	}
	mustContain(t, "CODE_SIGNING_POLICY.md", policy, "transfers no information to other networked systems", "privacy policy")
	mustContain(t, "CODE_SIGNING_POLICY.md", policy, "not a security\nscanner", "the no-hacking-tools clause needs an explicit answer")

	readme := readDeploymentFile(t, "README.md")
	mustContain(t, "README.md", readme, "## Code signing policy", "the home page must name the policy")
	mustContain(t, "README.md", readme, "CODE_SIGNING_POLICY.md", "the home page must link the policy")
}

// TestSignPathArtifactConfigurationMatchesTheBuild pins the artifact config
// against what the build actually produces: the archive root holds the exe and
// the metadata restrictions match the values gen-versioninfo.sh embeds. A
// mismatch makes every signing request fail at SignPath.
func TestSignPathArtifactConfigurationMatchesTheBuild(t *testing.T) {
	cfg := readDeploymentFile(t, ".signpath/artifact-configuration.xml")
	mustContain(t, ".signpath/artifact-configuration.xml", cfg, `path="link_ping_prometheus.exe"`, "the exe sits at the zip root")

	gen := readDeploymentFile(t, "installer/windows/gen-versioninfo.sh")
	mustContain(t, "installer/windows/gen-versioninfo.sh", gen, `-product-name "Link Ping Prometheus"`, "product name must match the artifact config")
	mustContain(t, "installer/windows/gen-versioninfo.sh", gen, `-original-name "link_ping_prometheus.exe"`, "original filename must match")

	gr := readDeploymentFile(t, ".goreleaser.yaml")
	mustContain(t, ".goreleaser.yaml", gr, "gen-versioninfo.sh", "the version resource must be generated before builds")
}

// TestLongTermRunbookCoversBothPlatforms pins the two-node runbook: it must
// describe the Linux and Windows sides, warn about the one-sided-secret trap,
// and give a daily check that reads /status and /metrics on both.
func TestLongTermRunbookCoversBothPlatforms(t *testing.T) {
	doc := readDeploymentFile(t, "docs/long-term-test.md")
	mustContain(t, "docs/long-term-test.md", doc, "-mode=client", "the prober side must be documented")
	mustContain(t, "docs/long-term-test.md", doc, "**Windows prober:**", "the Windows side must be documented")
	mustContain(t, "docs/long-term-test.md", doc, "/status", "daily checks read the process snapshot")
	mustContain(t, "docs/long-term-test.md", doc, "replay window is ±30 s", "clock sync is load-bearing")
	mustContain(t, "docs/long-term-test.md", doc, "one-sided secret", "the half-configured trap must be called out")

	index := readDeploymentFile(t, "docs/README.md")
	mustContain(t, "docs/README.md", index, "long-term-test.md", "the runbook must be in the docs index")
}

// TestPullScriptsIsolateHooksDirectory pins that both mesh config-pull scripts
// pre-create an owner-only empty hooks directory (rather than pointing at a
// non-existent shared temp path that another local user could race during fetch)
// and avoid predictable PID staging filenames.
func TestPullScriptsIsolateHooksDirectory(t *testing.T) {
	sh := readDeploymentFile(t, "deploy/mesh/pull-config.sh")
	mustContain(t, "deploy/mesh/pull-config.sh", sh, "mktemp -d", "hooksPath must be a pre-created 0700 empty dir")
	mustNotContain(t, "deploy/mesh/pull-config.sh", sh, "mktemp -u", "mktemp -u leaves a raceable non-existent path")
	mustNotContain(t, "deploy/mesh/pull-config.sh", sh, `tmp=$dest/.$file.tmp.$$`, "staging temp file must not use predictable PID")

	ps := readDeploymentFile(t, "deploy/mesh/pull-config.ps1")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "$noHooks = $null", "hooksPath variable must be initialised before try under StrictMode")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "Windows hooksPath dir must be ACL-locked to SYSTEM+Admins")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "@(Get-ChildItem -LiteralPath $noHooks -Force).Count -ne 0", "Windows hooksPath dir must be verified empty after Set-Acl")
	mustNotContain(t, "deploy/mesh/pull-config.ps1", ps, `'.tmp.' + $PID`, "Windows staging temp file must not use predictable $PID")
}

// TestReleaseMSIVerifiesCosignAndChecksum pins that the windows-msi release job
// cryptographically verifies checksums.txt via Cosign and checks the zip's
// SHA-256 before extracting or attesting the MSI, and that cosign-installer
// pins an explicit version.
func TestReleaseMSIVerifiesCosignAndChecksum(t *testing.T) {
	wf := readDeploymentFile(t, ".github/workflows/release.yml")
	mustContain(t, ".github/workflows/release.yml", wf, "cosign-release:", "cosign-installer must pin an explicit cosign version")
	msi := wf[indexOf(t, ".github/workflows/release.yml", wf, "  windows-msi:"):]
	verifyIdx := indexOf(t, ".github/workflows/release.yml", msi, "cosign verify-blob")
	hashIdx := indexOf(t, ".github/workflows/release.yml", msi, "Get-FileHash")
	extractIdx := indexOf(t, ".github/workflows/release.yml", msi, "Expand-Archive")
	if verifyIdx > extractIdx || hashIdx > extractIdx {
		t.Error(".github/workflows/release.yml: windows-msi must verify Cosign signature and SHA-256 BEFORE Expand-Archive")
	}
}

// TestAnsibleGuardrailsRejectShellMetacharacters pins that guardrails.yml
// rejects shell/PowerShell metacharacters in templated variables and includes
// log-file in the default owned-flag pattern.
func TestAnsibleGuardrailsRejectShellMetacharacters(t *testing.T) {
	guard := readDeploymentFile(t, "deploy/ansible/tasks/guardrails.yml")
	mustContain(t, "deploy/ansible/tasks/guardrails.yml", guard, "|log-file", "default owned flags must include log-file")
	mustContain(t, "deploy/ansible/tasks/guardrails.yml", guard, "link_ping_listen", "guardrails must validate link_ping_listen")
	mustContain(t, "deploy/ansible/tasks/guardrails.yml", guard, "link_ping_site_name", "guardrails must validate link_ping_site_name")
	mustContain(t, "deploy/ansible/tasks/guardrails.yml", guard, `[`+"`"+`$;|&<>()\'"\\\\]`, "guardrails must reject shell/PowerShell metacharacters, quotes, and backslashes in address/name vars")
}

// TestAnsibleGuardrailsValidateWindowsPathVars pins the Windows deployment
// variables interpolated into win_shell/PowerShell/SCM command lines: quotes,
// newlines, and shell/PowerShell metacharacters must be refused while Windows
// backslashes remain allowed in path variables.
func TestAnsibleGuardrailsValidateWindowsPathVars(t *testing.T) {
	guard := readDeploymentFile(t, "deploy/ansible/tasks/guardrails.yml")
	for _, v := range []string{
		"link_ping_windows_install_dir",
		"link_ping_log_dir",
		"link_ping_win_pull_dir",
		"link_ping_win_pull_work",
		"link_ping_config_key_path_win",
	} {
		needle := "(" + v + " | default('')) is not search('[\\r\\n`$;|&<>()\\'\"]')"
		mustContain(t, "deploy/ansible/tasks/guardrails.yml", guard, needle,
			"guardrails must reject newlines/quotes/metacharacters in "+v+" while allowing backslashes")
	}
	for _, v := range []string{"link_ping_service_name", "link_ping_config_pull_task"} {
		mustContain(t, "deploy/ansible/tasks/guardrails.yml", guard, "("+v+" | default('')) is not search('\\s')",
			"guardrails must reject whitespace/newlines in "+v)
		mustContain(t, "deploy/ansible/tasks/guardrails.yml", guard, "("+v+" | default('')) is not search('[`$;|&<>()\\'\"\\\\\\\\]')",
			"guardrails must reject metacharacters/quotes/backslashes in "+v)
	}
	mustContain(t, "deploy/ansible/tasks/guardrails.yml", guard, "link_ping_mode in ['server', 'client', 'both', 'probe']",
		"guardrails must constrain link_ping_mode to valid modes")
}

// TestPullScriptsRejectOptionLikeAndTraversingArgs pins the argument-injection
// guards: option-like repo/branch values need '--' termination, and the file
// name must stay a safe relative path inside the checkout.
func TestPullScriptsRejectOptionLikeAndTraversingArgs(t *testing.T) {
	sh := readDeploymentFile(t, "deploy/mesh/pull-config.sh")
	mustContain(t, "deploy/mesh/pull-config.sh", sh, `case "$repo" in -*)`, "sh must reject a -prefixed repo")
	mustContain(t, "deploy/mesh/pull-config.sh", sh, `case "$branch" in -*)`, "sh must reject a -prefixed branch")
	mustContain(t, "deploy/mesh/pull-config.sh", sh, `""|/*|\\*|-*|*..*|*:*)`, "sh must reject empty, rooted, option-like, traversing or colon file names")
	mustContain(t, "deploy/mesh/pull-config.sh", sh, `fetch --depth 1 origin -- "$branch"`, "sh fetch must terminate options before the branch")
	mustContain(t, "deploy/mesh/pull-config.sh", sh, `clone --depth 1 --branch "$branch" -- "$repo" "$work"`, "sh clone must terminate options before repo/work")

	ps := readDeploymentFile(t, "deploy/mesh/pull-config.ps1")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "$Repo.StartsWith('-') -or $Branch.StartsWith('-')", "ps must reject -prefixed repo/branch")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "[System.IO.Path]::IsPathRooted($File)", "ps must reject rooted file paths")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, `$File -match '(^|[\\/])\.\.([\\/]|$)'`, "ps must reject traversing file paths")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "$File.Contains(':')", "ps must reject colon in the file path")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "fetch --depth 1 origin -- $Branch", "ps fetch must terminate options before the branch")
	mustContain(t, "deploy/mesh/pull-config.ps1", ps, "clone --depth 1 --branch $Branch -- $Repo $Work", "ps clone must terminate options before repo/work")
}

// TestSigningTimestampUsesHTTPS pins the RFC 3161 timestamp endpoint: plaintext
// HTTP can be tampered with or stripped by a network attacker.
func TestSigningTimestampUsesHTTPS(t *testing.T) {
	for _, path := range []string{"installer/windows/sign-windows.sh", ".github/workflows/release.yml", "docs/release-signing.md"} {
		body := readDeploymentFile(t, path)
		mustContain(t, path, body, "https://timestamp.digicert.com", "signing timestamp URL must use HTTPS")
		mustNotContain(t, path, body, "http://timestamp.digicert.com", "plaintext signing timestamp URL must not remain")
	}
}
