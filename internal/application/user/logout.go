package user

import (
	"auth-service/internal/infrastructure/metrics"
	"auth-service/internal/infrastructure/persistence/redis"
	"auth-service/internal/shared"
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"

	"go.uber.org/zap"
)

// LogoutUseCase - сценарий выхода из системы
type LogoutUseCase struct {
	sessionRepo    session.Repository
	tokenBlacklist *redis.TokenBlacklist
	eventBus       shared.EventBus
	logger         *zap.Logger
	metrics        *metrics.Metrics
}

func NewLogoutUseCase(
	sessionRepo session.Repository,
	tokenBlacklist *redis.TokenBlacklist,
	eventBus shared.EventBus,
	logger *zap.Logger,
	metrics *metrics.Metrics,
) *LogoutUseCase {
	return &LogoutUseCase{
		sessionRepo:    sessionRepo,
		tokenBlacklist: tokenBlacklist,
		eventBus:       eventBus,
		logger:         logger,
		metrics:        metrics,
	}
}

// LogoutCommand - команда для выхода
type LogoutCommand struct {
	UserID    uint64
	SessionID uint64
	TokenID   string
	ExpiresAt time.Time
	Reason    string
}

// LogoutResult - результат выхода
type LogoutResult struct {
	Success bool
	Message string
}

func (uc *LogoutUseCase) Execute(ctx context.Context, cmd LogoutCommand) (*LogoutResult, error) {
	var logoutStatus string
	defer func() {
		uc.metrics.LogoutTotal.WithLabelValues(logoutStatus).Inc()
	}()

	uc.logger.Info("processing logout",
		zap.Uint64("user_id", cmd.UserID),
		zap.Uint64("session_id", cmd.SessionID),
		zap.String("token_id", cmd.TokenID))

	// Добавляем токен в blacklist
	if uc.tokenBlacklist != nil && cmd.TokenID != "" {
		if err := uc.tokenBlacklist.AddToken(ctx, cmd.TokenID, cmd.ExpiresAt); err != nil {
			uc.logger.Error("failed to blacklist token", zap.Error(err))
		} else {
			uc.metrics.TokenBlacklistedTotal.WithLabelValues("access").Inc()
			uc.logger.Info("token added to blacklist", zap.String("token_id", cmd.TokenID))
		}
	}

	// Находим и закрываем сессию
	sess, err := uc.sessionRepo.FindByID(ctx, cmd.SessionID)
	if err != nil {
		if err == session.ErrSessionNotFound {
			logoutStatus = "success"
			return &LogoutResult{
				Success: true,
				Message: "logged out successfully",
			}, nil
		}
		logoutStatus = "failure"
		return nil, fmt.Errorf("finding session: %w", err)
	}

	if sess.UserID() != cmd.UserID {
		logoutStatus = "failure"
		return &LogoutResult{
			Success: false,
			Message: "session does not belong to user",
		}, nil
	}

	if sess.ClosedAt() == nil {
		reason := cmd.Reason
		if reason == "" {
			reason = "user_logout"
		}

		if err := sess.Close(reason); err != nil {
			logoutStatus = "failure"
			return nil, fmt.Errorf("closing session: %w", err)
		}

		if err := uc.sessionRepo.Update(ctx, sess); err != nil {
			logoutStatus = "failure"
			return nil, fmt.Errorf("updating session: %w", err)
		}

		uc.metrics.TokenRevokedTotal.WithLabelValues("access").Inc()
	}

	logoutStatus = "success"
	uc.logger.Info("logout completed successfully",
		zap.Uint64("user_id", cmd.UserID),
		zap.Uint64("session_id", cmd.SessionID))

	uc.metrics.SessionsActive.Dec()
	uc.metrics.LogoutTotal.WithLabelValues("success").Inc()

	return &LogoutResult{
		Success: true,
		Message: "logged out successfully",
	}, nil
}
