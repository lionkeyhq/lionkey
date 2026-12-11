package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPolicyCommandRemoved(t *testing.T) {
	t.Setenv("LIONKEY_API", "")
	for _, args := range [][]string{
		{"policy"},
		{"policy", "openai", "--allow", "git push"},
		{"policy", "openai", "--clear"},
	} {
		var out, errOut bytes.Buffer
		code := Run(args, strings.NewReader(""), &out, &errOut)
		if code != exitUsage {
			t.Fatalf("Run(%v) = %d, want %d (errOut=%q)", args, code, exitUsage, errOut.String())
		}
		if !strings.Contains(errOut.String(), `unknown command "policy"`) {
			t.Fatalf("Run(%v) errOut = %q, want unknown command \"policy\"", args, errOut.String())
		}
	}
}
