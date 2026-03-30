package jwt

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TokenGenerator - генератор JWT токенов
type TokenGenerator struct {
	privateKey      *rsa.PrivateKey
	publicKey       *rsa.PublicKey
	issuer          string
	audience        string
	accessTokenTTL  time.Duration
	refreshTokenTTL time.Duration
}

// TokenGeneratorConfig - конфигурация генератора токенов
type TokenGeneratorConfig struct {
	PrivateKeyPath  string
	PublicKeyPath   string
	Issuer          string
	Audience        string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
}

// NewTokenGenerator - создает новый генератор токенов
func NewTokenGenerator(config TokenGeneratorConfig) (*TokenGenerator, error) {
	// Загружаем приватный ключ
	privateKey, err := loadPrivateKey(config.PrivateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("loading private key: %w", err)
	}

	// Загружаем публичный ключ
	publicKey, err := loadPublicKey(config.PublicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("loading public key: %w", err)
	}

	// Устанавливаем значения по умолчанию
	if config.AccessTokenTTL == 0 {
		config.AccessTokenTTL = 15 * time.Minute
	}
	if config.RefreshTokenTTL == 0 {
		config.RefreshTokenTTL = 7 * 24 * time.Hour
	}
	if config.Issuer == "" {
		config.Issuer = "auth-service"
	}
	if config.Audience == "" {
		config.Audience = "api"
	}

	return &TokenGenerator{
		privateKey:      privateKey,
		publicKey:       publicKey,
		issuer:          config.Issuer,
		audience:        config.Audience,
		accessTokenTTL:  config.AccessTokenTTL,
		refreshTokenTTL: config.RefreshTokenTTL,
	}, nil
}

// TokenClaims - структура claims JWT токена
type TokenClaims struct {
	UserID    uint64 `json:"user_id"`
	UserRole  string `json:"user_role,omitempty"`
	UserName  string `json:"user_name,omitempty"`
	SessionID uint64 `json:"session_id,omitempty"`
	jwt.RegisteredClaims
}

// GenerateAccessToken - генерирует access token
func (g *TokenGenerator) GenerateAccessToken(userID uint64, userRole, userName string, sessionID uint64) (string, error) {
	now := time.Now()

	jti := fmt.Sprintf("access-%d-%d-%d", userID, sessionID, now.UnixNano())

	claims := TokenClaims{
		UserID:    userID,
		UserRole:  userRole,
		UserName:  userName,
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti, // ← это поле должно быть заполнено
			ExpiresAt: jwt.NewNumericDate(now.Add(g.accessTokenTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    g.issuer,
			Audience:  jwt.ClaimStrings{g.audience},
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(g.privateKey)
}

// GenerateRefreshToken - генерирует refresh token
func (g *TokenGenerator) GenerateRefreshToken(userID uint64, sessionID uint64) (string, error) {
	now := time.Now()
	jti := fmt.Sprintf("refresh-%d-%d-%d", userID, sessionID, now.UnixNano())

	claims := TokenClaims{
		UserID:    userID,
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(now.Add(g.refreshTokenTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    g.issuer,
			Audience:  jwt.ClaimStrings{g.audience},
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(g.privateKey)
}

// GenerateTokenPair - генерирует пару токенов
func (g *TokenGenerator) GenerateTokenPair(userID uint64, userRole, userName string, sessionID uint64) (accessToken, refreshToken string, err error) {
	accessToken, err = g.GenerateAccessToken(userID, userRole, userName, sessionID)
	if err != nil {
		return "", "", fmt.Errorf("generating access token: %w", err)
	}

	refreshToken, err = g.GenerateRefreshToken(userID, sessionID)
	if err != nil {
		return "", "", fmt.Errorf("generating refresh token: %w", err)
	}

	return accessToken, refreshToken, nil
}

// GetPublicKey - возвращает публичный ключ
func (g *TokenGenerator) GetPublicKey() *rsa.PublicKey {
	return g.publicKey
}

// loadPrivateKey - загружает приватный ключ из PEM файла
func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading private key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM block containing private key")
	}

	// Пробуем PKCS8
	privateKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err == nil {
		if rsaKey, ok := privateKey.(*rsa.PrivateKey); ok {
			return rsaKey, nil
		}
	}

	// Пробуем PKCS1
	privateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	if err == nil {
		if rsaKey, ok := privateKey.(*rsa.PrivateKey); ok {
			return rsaKey, nil
		}
	}

	return nil, fmt.Errorf("failed to parse private key: %w", err)
}

// loadPublicKey - загружает публичный ключ из PEM файла
func loadPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading public key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM block containing public key")
	}

	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %w", err)
	}

	rsaKey, ok := publicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not RSA type")
	}

	return rsaKey, nil
}
