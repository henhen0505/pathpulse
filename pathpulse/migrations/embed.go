// Package migrations embeds the SQL migration files so the collector binary
// can apply them without the source tree (go:embed cannot reach a parent
// directory, so the embed lives next to the SQL).
package migrations

import "embed"

// FS holds every NNN_name.up.sql / NNN_name.down.sql file. The runner in
// internal/store/postgres applies only the .up.sql files.
//
//go:embed *.sql
var FS embed.FS
