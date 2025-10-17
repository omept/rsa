package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/gob"
	"encoding/pem"
	"os"

	"github.com/joho/godotenv"
	"github.com/omept/rsa/checkerr"
)

// main generates RSA public and private keys and save them locally in PEM and Gob encoding
func main() {
	err := godotenv.Load()
	checkerr.CheckError(err)

	var reader = rand.Reader
	bitSize := 2048
	key, err := rsa.GenerateKey(reader, bitSize)
	checkerr.CheckError(err)
	publicKey := key.PublicKey
	privatePEMFile := os.Getenv("PRIVATE_PEM_FILE")
	publicKeyFile := os.Getenv("PUBLIC_KEY_FILE")
	gobFile := os.Getenv("GOB_FILE")

	savePublicKey(publicKeyFile, publicKey)
	savePrivateKey(privatePEMFile, *key)
	saveAsGob(gobFile, key)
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
	defer outputFile.Close()
	encoder := gob.NewEncoder(outputFile)
	encoder.Encode(key)
}
