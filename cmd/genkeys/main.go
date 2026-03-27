// cmd/genkeys/main.go
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
)

func main() {
	// Генерация приватного ключа
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}

	// Сохраняем приватный ключ в PKCS1 формате
	privateFile, err := os.Create("keys/private.pem")
	if err != nil {
		log.Fatal(err)
	}
	defer privateFile.Close()

	privateBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	}
	if err := pem.Encode(privateFile, privateBlock); err != nil {
		log.Fatal(err)
	}

	// Извлекаем публичный ключ
	publicKey := &privateKey.PublicKey

	// Сохраняем публичный ключ
	publicFile, err := os.Create("keys/public.pem")
	if err != nil {
		log.Fatal(err)
	}
	defer publicFile.Close()

	publicBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		log.Fatal(err)
	}

	publicBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicBytes,
	}
	if err := pem.Encode(publicFile, publicBlock); err != nil {
		log.Fatal(err)
	}

	log.Println("Keys generated successfully!")
}
