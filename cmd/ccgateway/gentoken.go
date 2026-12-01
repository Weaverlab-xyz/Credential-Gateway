package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
)

// genToken prints a random secret (256 bits) suitable for a caller's token_env / token_file.
// Put it in the application's secret store and in the gateway's environment or a mounted file;
// the gateway never writes it anywhere.
func genToken() {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("no randomness available: %v", err)
	}
	fmt.Println(base64.RawURLEncoding.EncodeToString(b))
}
