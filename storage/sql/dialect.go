package sql

import "errors"

// Dialect represents a supported SQL database dialect.
type Dialect string

const (
	DialectPostgres Dialect = "postgres"
	DialectMySQL    Dialect = "mysql"
	DialectSQLite   Dialect = "sqlite"
)

var (
	// ErrUnsupportedDialect is returned when an unsupported database dialect is supplied.
	ErrUnsupportedDialect = errors.New("storage/sql: unsupported dialect")
)
