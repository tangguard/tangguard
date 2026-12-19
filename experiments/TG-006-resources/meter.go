//go:build tg_resources

package storage

// #include <sqlite3.h>
import "C"

func sqliteBytes() int64 { return int64(C.sqlite3_memory_used()) }
