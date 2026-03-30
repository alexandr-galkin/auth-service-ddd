package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
	"path/filepath"
)

func main() {
	// Создаем директорию keys если её нет
	keysDir := "keys"
	if err := os.MkdirAll(keysDir, 0755); err != nil {
		log.Fatal("Failed to create keys directory:", err)
	}

	// Генерируем приватный ключ
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal("Failed to generate private key:", err)
	}

	// Сохраняем приватный ключ в PKCS1 формате
	privateFile, err := os.Create(filepath.Join(keysDir, "private.pem"))
	if err != nil {
		log.Fatal("Failed to create private key file:", err)
	}
	defer privateFile.Close()

	privateBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	}
	if err := pem.Encode(privateFile, privateBlock); err != nil {
		log.Fatal("Failed to encode private key:", err)
	}

	// Извлекаем публичный ключ
	publicKey := &privateKey.PublicKey

	// Сохраняем публичный ключ
	publicFile, err := os.Create(filepath.Join(keysDir, "public.pem"))
	if err != nil {
		log.Fatal("Failed to create public key file:", err)
	}
	defer publicFile.Close()

	publicBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		log.Fatal("Failed to marshal public key:", err)
	}

	publicBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicBytes,
	}
	if err := pem.Encode(publicFile, publicBlock); err != nil {
		log.Fatal("Failed to encode public key:", err)
	}

	log.Println("✅ Keys generated successfully!")
	log.Println("   Private key: keys/private.pem")
	log.Println("   Public key:  keys/public.pem")
}
