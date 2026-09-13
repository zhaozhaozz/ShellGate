// Package webembed embeds the built web UI (web/dist copied to dist/).
package webembed

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS returns the UI file system, or nil when the UI has not been built.
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil
	}
	if f, err := sub.Open("index.html"); err == nil {
		f.Close()
		return sub
	}
	return nil
}
