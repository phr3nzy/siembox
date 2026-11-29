package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var DistFS embed.FS

// SubFS returns the embedded dist/ root filesystem for HTTP static serving.
func SubFS() fs.FS {
	sub, err := fs.Sub(DistFS, "dist")
	if err != nil {
		return DistFS
	}
	return sub
}
