package cmd

import (
	"strings"
	"testing"
)

// -h named PROTOCOL in the usage line without saying what could go there, so
// every protocol has to reach the help.
func TestProtocolHelpListsEveryProtocol(t *testing.T) {
	help := protocolHelp()

	for _, protocol := range authProtocols {
		if !strings.Contains(help, protocol) {
			t.Errorf("protocol %q is missing from the help", protocol)
		}
	}

	// Both subcommands take the same argument, so neither may be left
	// describing it only in the usage line.
	for _, cmd := range []struct {
		name string
		long string
	}{
		{"auth udp", authUdpCmd.Long},
		{"auth tls", authTlsCmd.Long},
	} {
		if !strings.Contains(cmd.long, "PROTOCOL") {
			t.Errorf("%s Long does not describe PROTOCOL", cmd.name)
		}
		for _, protocol := range authProtocols {
			if !strings.Contains(cmd.long, protocol) {
				t.Errorf("%s Long is missing protocol %q", cmd.name, protocol)
			}
		}
	}
}

// The help reads its flag lists back out of the same require* sets prerun
// enforces. This is what holds the two together: anything prerun can refuse a
// run over has to be something the help told the operator to pass.
func TestProtocolFlagsCoverEverythingPrerunRequires(t *testing.T) {
	t.Cleanup(func() {
		macAddress, username, password = "", "", ""
		clientCertificate, caCertificate, tunnelCACertificate = "", "", ""
		insecure = false
	})

	for _, protocol := range authProtocols {
		t.Run(protocol, func(t *testing.T) {
			// Nothing supplied, so missingValues names every requirement this
			// protocol has.
			macAddress, username, password = "", "", ""
			clientCertificate, caCertificate, tunnelCACertificate = "", "", ""
			insecure = false

			listed := make(map[string]struct{}, len(protocolFlags(protocol)))
			for _, f := range protocolFlags(protocol) {
				listed[strings.TrimPrefix(f, "--")] = struct{}{}
			}

			for _, missing := range missingValues(protocol) {
				if _, ok := listed[missing]; !ok {
					t.Errorf("prerun requires %q but the help does not list it for %s",
						missing, protocol)
				}
			}
		})
	}
}

// A protocol that needs nothing beyond the positional arguments would print a
// bare name with an empty column, which reads as an oversight rather than as a
// fact. mab and pap do need a flag, so the column is never empty today.
func TestEveryProtocolNamesAtLeastOneFlag(t *testing.T) {
	for _, protocol := range authProtocols {
		if len(protocolFlags(protocol)) == 0 {
			t.Errorf("protocol %q lists no flags, leaving a blank column in -h", protocol)
		}
	}
}
