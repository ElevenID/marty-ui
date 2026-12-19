// Command marty-oid4vcgo-shadow compares already prepared Marty artifacts
// with the released library. It has no listener, signer or authorization API.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/dcql"
)

func main() {
	if !observe(os.Stdin, os.Stdout) {
		os.Exit(1)
	}
}

func observe(in io.Reader, out io.Writer) bool {
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 4096), 32*1024+1)
	for lines.Scan() {
		// Only fixed labels leave this process. Library errors may include
		// issuer URLs, credential IDs or query data.
		if _, err := fmt.Fprintln(out, "oid4vcgo_shadow", compare(lines.Bytes())); err != nil {
			return false
		}
	}
	return lines.Err() == nil
}

func compare(line []byte) string {
	var pair []json.RawMessage
	if json.Unmarshal(line, &pair) != nil || len(pair) != 2 {
		return "invalid_frame"
	}
	switch string(pair[0]) {
	case `"issuer"`:
		m, err := oid4vci.DecodeMetadata(pair[1])
		if err != nil {
			return "issuer_decode_error"
		}
		inScope, other := false, false
		for _, c := range m.CredentialConfigurationsSupported {
			if supported(c.Format) {
				inScope = true
			} else {
				other = true
			}
		}
		switch {
		case !inScope:
			return "issuer_out_of_scope"
		case other:
			return "issuer_decoded_mixed"
		default:
			return "issuer_decoded"
		}
	case `"dcql"`:
		var q dcql.Query
		if json.Unmarshal(pair[1], &q) != nil {
			return "dcql_decode_error"
		}
		for _, c := range q.Credentials {
			if !supported(c.Format) {
				return "dcql_out_of_scope"
			}
		}
		if q.Validate() != nil {
			return "dcql_invalid"
		}
		return "dcql_valid"
	default:
		return "invalid_frame"
	}
}

func supported(format string) bool {
	return format == "dc+sd-jwt" || format == "mso_mdoc"
}
