package recovery

import (
	_ "embed"
	"slices"
	"strconv"
	"strings"
)

// These source versions have a verified recovery procedure. The standalone
// operator SQL uses the same list, materialized by scripts/update_recovery_sql.py.
//
//go:embed schemas.txt
var schemaList string

var supportedSchemas = strings.Fields(schemaList)

func supportsSchema(version int) bool {
	return slices.Contains(supportedSchemas, strconv.Itoa(version))
}
