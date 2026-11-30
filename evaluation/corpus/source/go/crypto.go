package main
import ("crypto/md5"; "crypto/rand"; "crypto/rsa")
func f() { _ = md5.New(); _, _ = rsa.GenerateKey(rand.Reader, 2048) }
