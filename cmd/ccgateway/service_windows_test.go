//go:build windows

package main

import "testing"

func TestResolveAccount(t *testing.T) {
	for in, want := range map[string]string{
		"virtual":                   `NT SERVICE\CredentialGateway`,
		"Virtual":                   `NT SERVICE\CredentialGateway`,
		`NT AUTHORITY\LocalService`: `NT AUTHORITY\LocalService`,
		`CORP\svc-gateway`:          `CORP\svc-gateway`,
	} {
		if got := resolveAccount(in, "CredentialGateway"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if got := resolveAccount("virtual", "Other"); got != `NT SERVICE\Other` {
		t.Errorf("the virtual account follows the service name: %q", got)
	}
}

func TestTheDefaultAccountIsPrivate(t *testing.T) {
	got := resolveAccount(defaultAccount, defaultServiceName)
	if sharedAccount(got) || !isVirtualAccount(got, defaultServiceName) {
		t.Fatalf("the default account must be this service's own virtual account, got %q", got)
	}
}

func TestSharedAccountIsRecognised(t *testing.T) {
	for _, a := range []string{`NT AUTHORITY\LocalService`, `nt authority\networkservice`, `NT AUTHORITY\SYSTEM`, "LocalSystem"} {
		if !sharedAccount(a) {
			t.Errorf("%s is shared by other services", a)
		}
	}
	for _, a := range []string{`NT SERVICE\CredentialGateway`, `CORP\svc-gateway`} {
		if sharedAccount(a) {
			t.Errorf("%s is private to this service", a)
		}
	}
}
