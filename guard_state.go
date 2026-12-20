package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Existing directories can be links. Resolve them before testing containment.
func outputPath(p string) (string, error) {
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		return "", err
	}
	p = filepath.Join(parent, filepath.Base(p))
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("expected regular file: %s", p)
	}
	return p, nil
}

func distinctPaths(paths ...string) error {
	for i, p := range paths {
		a, _ := os.Stat(p)
		for _, q := range paths[:i] {
			b, _ := os.Stat(q)
			if strings.EqualFold(p, q) || a != nil && b != nil && os.SameFile(a, b) {
				return fmt.Errorf("guard file paths overlap: %s and %s", p, q)
			}
		}
	}
	return nil
}

func (gp *guardPolicy) resolvePaths(policyPath string) error {
	policyPath, err := outputPath(policyPath)
	if err != nil {
		return err
	}
	resolve := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(filepath.Dir(policyPath), p)
	}
	root, err := filepath.EvalSymlinks(resolve(gp.WorkspaceRoot))
	if err != nil {
		return err
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		return fmt.Errorf("invalid workspace root %q", root)
	}
	gp.WorkspaceRoot = root
	// A blank path selects a sibling of the workspace. Operators can instead
	// specify a private directory writable only by the verifier.
	for ptr, suffix := range map[*string]string{&gp.SnapshotPath: "guard_snapshot.json", &gp.ReceiptsPath: "receipts.jsonl"} {
		p := *ptr
		if p == "" {
			p = filepath.Join(filepath.Dir(root), "."+filepath.Base(root)+"."+suffix)
		}
		p, err = outputPath(resolve(p))
		if err != nil {
			return err
		}
		if rel, e := filepath.Rel(root, p); e == nil && filepath.IsLocal(rel) {
			return fmt.Errorf("%s must be outside workspace %s", suffix, root)
		}
		*ptr = p
	}
	return distinctPaths(policyPath, gp.SnapshotPath, gp.ReceiptsPath)
}

// Bind the resolved executable and the runner's explicit environment to the
// freeze. Store the digest only, never environment contents.
func (gp *guardPolicy) bindVerifier() error {
	if len(gp.VerifierCmd) == 0 {
		return nil
	}
	file := gp.VerifierCmd[0]
	if !filepath.IsAbs(file) && filepath.Base(file) != file {
		file = filepath.Join(gp.WorkspaceRoot, file)
	}
	file, err := exec.LookPath(file)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(file) {
		return errors.New("verifier needs an absolute executable")
	}
	gp.VerifierCmd[0] = file
	gp.runnerEnv = []string{}
	// The verifier sees only these variables plus the policy's verifier_env
	// names. Their values are bound to the freeze through policyHash.
	keys := []string{"PATH", "PATHEXT", "SystemRoot", "SystemDrive", "WINDIR", "COMSPEC", "ProgramData", "ProgramFiles", "TEMP", "TMP", "TMPDIR", "HOME", "HOMEDRIVE", "HOMEPATH", "USERPROFILE", "USERNAME", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL", "GOROOT", "GOCACHE", "GOPATH", "GOMODCACHE", "GOENV", "GOFLAGS", "GOWORK", "CGO_ENABLED", "GOTOOLCHAIN"}
	for _, key := range append(keys, gp.VerifierEnv...) {
		if v, ok := os.LookupEnv(key); ok {
			gp.runnerEnv = append(gp.runnerEnv, key+"="+v)
		}
	}
	return nil
}

func (gp *guardPolicy) policyHash() string {
	return fmt.Sprintf("%x", sha256.Sum256(canonical([]any{gp, gp.runnerEnv})))
}
