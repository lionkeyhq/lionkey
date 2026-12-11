//go:build !testapi

package main

// allowTestAPI is false in every shipped build: the binary only talks to LionKey production and tenant APIs.
// It is a var only so this package's tests (testmain_test.go) can point the CLI at local fake servers.
var allowTestAPI = false
