package main
import ("crypto/sha512"; "crypto/tls")
var cfg = &tls.Config{ MinVersion: tls.VersionTLS13 }
func h() { _ = sha512.New() }
