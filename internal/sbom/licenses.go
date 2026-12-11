package sbom

// licenses are the SPDX license identifiers of the modules jwt links.
// TestLicenses fails when go.mod requires a module that is not here, and
// checks each one against the license file of the version required, so
// adding or upgrading a dependency means checking its license.
var licenses = map[string]string{
	"go.pennock.tech/jwt":         "Apache-2.0",
	"stdlib":                      "BSD-3-Clause",
	"github.com/cloudflare/circl": "BSD-3-Clause",
	"github.com/decred/dcrd/dcrec/secp256k1/v4": "ISC",
	"github.com/nats-io/nkeys":                  "Apache-2.0",
	"golang.org/x/crypto":                       "BSD-3-Clause",
	"golang.org/x/sys":                          "BSD-3-Clause",
}
