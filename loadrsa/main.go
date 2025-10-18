package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/gob"
	"encoding/pem"
	"io"
	"log"
	"os"

	"github.com/joho/godotenv"
	"github.com/omept/rsa/checkerr"
)

// main loads locally saved PEM(public and private) and Gob encoding of a RSA key
func main() {
	err := godotenv.Load()
	checkerr.CheckError(err)

	privatePEMFile := os.Getenv("PRIVATE_PEM_FILE")
	publicKeyFile := os.Getenv("PUBLIC_KEY_FILE")
	gobFile := os.Getenv("GOB_FILE")
	loadPEMPrivatekey(privatePEMFile)
	loadPEMPublickey(publicKeyFile)
	loadGobRSAkey(gobFile)
}

func loadPEMPublickey(fileName string) {
	file, err := os.Open(fileName)
	checkerr.CheckError(err)
	defer file.Close()
	var memFile bytes.Buffer
	var bucket [512]byte
	for {
		n, err := file.Read(bucket[:])
		if n == 0 {
			break
		}
		if err == io.EOF {
			break
		}

		if err != nil {
			log.Println("error: ", err.Error())
			break
		}
		memFile.Write(bucket[:n])
	}

	decoded, _ := pem.Decode(memFile.Bytes())
	if decoded == nil {
		log.Fatalln("error loading bytes from pem decoding")
	}

	key, err := x509.ParsePKCS1PublicKey(decoded.Bytes)

	if err != nil {
		log.Fatalln("error: ", err.Error())
	}
	log.Println("loaded public.key Modulus: ", key.N.String())

}

func loadPEMPrivatekey(fileName string) {
	file, err := os.Open(fileName)
	checkerr.CheckError(err)
	defer file.Close()
	var memFile bytes.Buffer
	var bucket [512]byte
	for {
		n, err := file.Read(bucket[:])
		if n == 0 {
			break
		}
		if err == io.EOF {
			memFile.Write(bucket[:n])
			break
		}

		if err != nil {
			log.Println("error: ", err.Error())
			break
		}

		memFile.Write(bucket[:n])
	}

	decoded, _ := pem.Decode(memFile.Bytes())
	if decoded == nil {
		log.Fatalln("error loading bytes from pem decoding")
	}

	key, err := x509.ParsePKCS1PrivateKey(decoded.Bytes)

	if err != nil {
		log.Fatalln("error: ", err)
	}

	log.Println("loaded private.key Modulus: ", key.N.String())

}

func loadGobRSAkey(fileName string) {
	file, err := os.Open(fileName)
	checkerr.CheckError(err)
	defer file.Close()
	decoder := gob.NewDecoder(file)
	var key rsa.PrivateKey
	decoder.Decode(&key)
	log.Println("loaded Gob file RSA private key  Modulus: ", key.N.String())

}
