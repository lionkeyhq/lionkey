package main

import (
	"embed"
	"io/fs"
)

//go:embed dashui
var dashUIEmbed embed.FS

//go:embed dashui/static/lion-template.png
var menubarIcon []byte

// dashUIFS returns the embedded UI rooted so that "index.html" and "static/app.js" resolve.
func dashUIFS() fs.FS {
	sub, err := fs.Sub(dashUIEmbed, "dashui")
	if err != nil {
		panic(err)
	}
	return sub
}
