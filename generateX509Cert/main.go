package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"time"

	"github.com/joho/godotenv"
	"github.com/omept/rsa/checkerr"
)

// main creates a self signed certificate for an organization. It uses a RSA generated key.
func main() {

	err := godotenv.Load()
	checkerr.CheckError(err)

	random := rand.Reader
	privatePEMFile := os.Getenv("PRIVATE_PEM_FILE")
	key := loadKey(privatePEMFile) // load generated RSA key
	now := time.Now()
	then := now.Add(time.Second * 60 * 60 * 24 * 365) // one year

	orgCommonName := os.Getenv("ORG_COMMON_NAME")
	orgName := os.Getenv("ORG_NAME")
	orgDNS1 := os.Getenv("ORG_DNS1")
	orgDNS2 := os.Getenv("ORG_DNS2")

	// set template for certificate creation
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   orgCommonName,
			Organization: []string{orgName},
		},
		NotBefore:             now,
		NotAfter:              then,
		SubjectKeyId:          []byte(orgName),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{orgDNS1, orgDNS2},
	}

	// create the X.509 v3 certificate and write it to a file
	certBytes, err := x509.CreateCertificate(random, &template, &template, &key.PublicKey, &key)
	checkerr.CheckError(err)
	certFile, err := os.Create(fmt.Sprintf("%s.cert", orgCommonName))
	checkerr.CheckError(err)
	defer certFile.Close()
	certFile.Write(certBytes)

	// write cert bytes to PEM (PRIVACY ENHANCED MAIL) encoding and write to a file
	certPEMFile, err := os.Create(fmt.Sprintf("%s.cert.pem", orgCommonName))
	checkerr.CheckError(err)
	defer certPEMFile.Close()
	block := pem.Block{Type: "CERTIFICATE", Bytes: certBytes}
	pem.Encode(certPEMFile, &block)

}

func loadKey(filename string) *rsa.PrivateKey {
	file, err := os.Open(filename)
	checkerr.CheckError(err)
	defer file.Close()
	var bucket [512]byte
	var memFile bytes.Buffer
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
			log.Fatalln("error: ", err.Error())
		}
		memFile.Write(bucket[:n])
	}

	block, _ := pem.Decode(memFile.Bytes())
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	checkerr.CheckError(err)
	return key
}
