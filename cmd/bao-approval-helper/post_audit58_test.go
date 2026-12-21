package main

import (
	"reflect"
	"strings"
	"testing"
)

// TestSplitSubcommandSkipsFlagValues covers #58.
// A flag value may equal a subcommand name.
// The scan must not split at the value.
func TestSplitSubcommandSkipsFlagValues(t *testing.T) {
	cases := []struct {
		args []string
		pre  []string
		rest []string
	}{
		{
			args: []string{"-scope", "ssh", "ssh",
				"-principal", "agent", "web01"},
			pre:  []string{"-scope", "ssh"},
			rest: []string{"ssh", "-principal", "agent", "web01"},
		},
		{
			args: []string{"-principal", "priv", "ssh", "web01"},
			pre:  []string{"-principal", "priv"},
			rest: []string{"ssh", "web01"},
		},
		{
			args: []string{"-config=/tmp/kubectl.json", "kubectl"},
			pre:  []string{"-config=/tmp/kubectl.json"},
			rest: []string{"kubectl"},
		},
		{
			args: []string{"--scope=ssh", "ssh", "web01"},
			pre:  []string{"--scope=ssh"},
			rest: []string{"ssh", "web01"},
		},
		{
			args: []string{"priv", "--", "/bin/true"},
			pre:  nil,
			rest: []string{"priv", "--", "/bin/true"},
		},
		{
			args: []string{"-scope", "ssh"},
			pre:  []string{"-scope", "ssh"},
			rest: nil,
		},
	}
	for _, one := range cases {
		pre, rest := splitSubcommand(one.args)
		if !reflect.DeepEqual(pre, one.pre) ||
			!reflect.DeepEqual(rest, one.rest) {
			t.Fatalf("split %v = %v, %v; want %v, %v",
				one.args, pre, rest, one.pre, one.rest)
		}
	}
}

// TestPrivCommandClaimNamesApplet covers #58.
// A multicall symlink keeps its applet name.
// The claim names the resolved exe and the applet.
func TestPrivCommandClaimNamesApplet(t *testing.T) {
	command, applet, err := privCommandClaim(
		"/run/current-system/sw/bin/kmod",
		[]string{"modprobe", "nvidia"})
	if err != nil {
		t.Fatal(err)
	}
	if applet != "modprobe" {
		t.Fatalf("applet = %q, want modprobe", applet)
	}
	if !strings.Contains(command, "/run/current-system/sw/bin/kmod") ||
		!strings.Contains(command, "modprobe") ||
		!strings.Contains(command, "nvidia") {
		t.Fatalf("command claim = %q", command)
	}
	// A plain name needs no applet note.
	command, applet, err = privCommandClaim(
		"/bin/true", []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if applet != "true" || command != "/bin/true" {
		t.Fatalf("plain claim = %q applet %q", command, applet)
	}
	// A path argv0 keeps only its base name as applet.
	_, applet, err = privCommandClaim(
		"/bin/systemctl", []string{"/run/wrappers/bin/reboot"})
	if err != nil {
		t.Fatal(err)
	}
	if applet != "reboot" {
		t.Fatalf("applet = %q, want reboot", applet)
	}
	// A bad applet name refuses.
	if _, _, err := privCommandClaim(
		"/bin/true", []string{"-evil"}); err == nil {
		t.Fatal("leading-hyphen applet accepted")
	}
	// The digest binds the applet name.
	a := commandDigest("/bin/kmod", "modprobe",
		[]string{"modprobe", "x"}, "agent", "h", "/srv")
	b := commandDigest("/bin/kmod", "rmmod",
		[]string{"modprobe", "x"}, "agent", "h", "/srv")
	if a == b {
		t.Fatal("digest does not bind applet name")
	}
}
