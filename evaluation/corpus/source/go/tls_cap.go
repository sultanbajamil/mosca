package main
import "crypto/tls"
var cfg = &tls.Config{ MaxVersion: tls.VersionTLS12 }
