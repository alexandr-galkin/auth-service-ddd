package user

import (
	"auth-service/internal/infrastructure/auth/jwt"
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"
)

// RefreshTokenUseCase - сценарий обновления токена
type RefreshTokenUseCase struct {
	tokenGenerator TokenGenerator
	tokenParser    TokenParser
	sessionRepo    session.Repository
}

// TokenParser - интерфейс для парсинга токенов
type TokenParser interface {
	ParseRefreshToken(token string) (*jwt.TokenClaims, error)
}

func NewRefreshTokenUseCase(
	tokenGenerator TokenGenerator,
	tokenParser TokenParser,
	sessionRepo session.Repository,
) *RefreshTokenUseCase {
	return &RefreshTokenUseCase{
		tokenGenerator: tokenGenerator,
		tokenParser:    tokenParser,
		sessionRepo:    sessionRepo,
	}
}

// RefreshTokenCommand - команда для обновления токена
type RefreshTokenCommand struct {
	RefreshToken string
}

// RefreshTokenResult - результат обновления
type RefreshTokenResult struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
}

func (uc *RefreshTokenUseCase) Execute(ctx context.Context, cmd RefreshTokenCommand) (*RefreshTokenResult, error) {
	// Парсим refresh token
	claims, err := uc.tokenParser.ParseRefreshToken(cmd.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	// Проверяем, существует ли активная сессия
	_, err = uc.sessionRepo.FindByID(ctx, claims.SessionID)
	if err != nil {
		return nil, fmt.Errorf("session not found: %w", err)
	}

	// Генерируем новую пару токенов
	accessToken, err := uc.tokenGenerator.GenerateAccessToken(claims.UserID, "", "", claims.SessionID)
	if err != nil {
		return nil, fmt.Errorf("generating access token: %w", err)
	}

	newRefreshToken, err := uc.tokenGenerator.GenerateRefreshToken(claims.UserID, claims.SessionID)
	if err != nil {
		return nil, fmt.Errorf("generating refresh token: %w", err)
	}

	return &RefreshTokenResult{
		AccessToken:  accessToken,
		RefreshToken: newRefreshToken,
		ExpiresAt:    time.Now().Add(15 * time.Minute),
	}, nil
}
