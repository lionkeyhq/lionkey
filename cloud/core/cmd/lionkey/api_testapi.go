//go:build testapi

package main

// allowTestAPI lets staging builds (-tags testapi) use --api / LIONKEY_API / the stored device host.
var allowTestAPI = true
