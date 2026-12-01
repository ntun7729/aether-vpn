//go:build windows

package main

import _ "embed"

//go:embed wintun/wintun.dll
var embeddedWintunDLL []byte
