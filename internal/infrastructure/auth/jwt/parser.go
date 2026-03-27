package jwt

import (
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// TokenParser - парсер JWT токенов
type TokenParser struct {
	publicKey *rsa.PublicKey
}

// NewTokenParser - создает новый парсер токенов
func NewTokenParser(publicKey *rsa.PublicKey) *TokenParser {
	return &TokenParser{
		publicKey: publicKey,
	}
}

// ParseAccessToken - парсит и валидирует access token
func (p *TokenParser) ParseAccessToken(tokenString string) (*TokenClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Проверяем метод подписи
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return p.publicKey, nil
	})

	if err != nil {
		return nil, fmt.Errorf("parsing token: %w", err)
	}

	claims, ok := token.Claims.(*TokenClaims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token claims")
	}

	// Проверяем, что это access token (имеет role)
	if claims.UserRole == "" {
		return nil, errors.New("not an access token")
	}

	return claims, nil
}

// ParseRefreshToken - парсит и валидирует refresh token
func (p *TokenParser) ParseRefreshToken(tokenString string) (*TokenClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return p.publicKey, nil
	})

	if err != nil {
		return nil, fmt.Errorf("parsing refresh token: %w", err)
	}

	claims, ok := token.Claims.(*TokenClaims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token claims")
	}

	// Проверяем, что это refresh token (не имеет role)
	if claims.UserRole != "" {
		return nil, errors.New("not a refresh token")
	}

	return claims, nil
}

// ValidateToken - общая валидация токена (определяет тип автоматически)
func (p *TokenParser) ValidateToken(tokenString string) (*TokenClaims, string, error) {
	// Сначала пробуем как access token
	claims, err := p.ParseAccessToken(tokenString)
	if err == nil {
		return claims, "access", nil
	}

	// Затем как refresh token
	claims, err = p.ParseRefreshToken(tokenString)
	if err == nil {
		return claims, "refresh", nil
	}

	return nil, "", errors.New("invalid token")
}

// ExtractUserID - извлекает user_id из токена без полной валидации
func (p *TokenParser) ExtractUserID(tokenString string) (uint64, error) {
	token, _, err := new(jwt.Parser).ParseUnverified(tokenString, &TokenClaims{})
	if err != nil {
		return 0, fmt.Errorf("parsing token: %w", err)
	}

	claims, ok := token.Claims.(*TokenClaims)
	if !ok {
		return 0, errors.New("invalid claims")
	}

	return claims.UserID, nil
}
