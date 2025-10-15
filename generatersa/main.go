package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/gob"
	"encoding/pem"
	"os"

	"github.com/omept/rsa/checkerr"
)

// main generates RSA public and private keys and save them locally in PEM and Gob encoding
func main() {
	var reader = rand.Reader
	bitSize := 2048
	key, err := rsa.GenerateKey(reader, bitSize)
	checkerr.CheckError(err)
	publicKey := key.PublicKey
	savePublicKey("public.key", publicKey)
	savePrivateKey("private.pem", *key)
	saveAsGob("key.gob", key)
}

func savePublicKey(fileName string, pKey rsa.PublicKey) {
	file, err := os.Create(fileName)
	checkerr.CheckError(err)
	defer file.Close()

	publicKey := pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&pKey)}
	pem.Encode(file, &publicKey)
}

func savePrivateKey(fileName string, pKey rsa.PrivateKey) {
	file, err := os.Create(fileName)
	checkerr.CheckError(err)
	defer file.Close()

	privateKey := pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(&pKey)}
	pem.Encode(file, &privateKey)
}

func saveAsGob(fileName string, key any) {
	outputFile, err := os.Create(fileName)
	checkerr.CheckError(err)
	encoder := gob.NewEncoder(outputFile)
	encoder.Encode(key)
}
