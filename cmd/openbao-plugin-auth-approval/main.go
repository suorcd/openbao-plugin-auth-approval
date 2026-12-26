package main

import (
	"os"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/api/v2"
	"github.com/openbao/openbao/sdk/v2/plugin"

	approval "github.com/agent-proxyd/openbao-plugin-auth-approval/plugin"
)

// version is stamped by GoReleaser and flake.nix via
// -ldflags "-X main.version=vX.Y.Z". It must stay a v-prefixed
// semantic version: OpenBao's versioned plugin registration
// compares it against the registered version and rejects a
// mismatch. The default is a valid prerelease semver so an
// unstamped local build still registers, clearly as a dev build.
var version = "v0.0.0-dev"

func main() {
	apiClientMeta := &api.PluginAPIClientMeta{}
	flags := apiClientMeta.FlagSet()
	flags.Parse(os.Args[1:])

	logger := hclog.New(&hclog.LoggerOptions{})
	logger.Info("plugin starting", "version", version)

	approval.RunningVersion = version

	tlsConfig := apiClientMeta.GetTLSConfig()
	tlsProviderFunc := api.VaultPluginTLSProvider(tlsConfig)

	// ServeMultiplex is current OpenBao guidance for auth and
	// secrets plugins, so OpenBao can reuse one plugin process
	// across mounts. TLSProviderFunc keeps compatibility with
	// older hosts that do not support automatic mTLS.
	err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: approval.Factory,
		TLSProviderFunc:    tlsProviderFunc,
	})
	if err != nil {
		logger.Error("plugin shutting down", "error", err)
		os.Exit(1)
	}
}
