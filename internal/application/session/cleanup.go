package session

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"

	"go.uber.org/zap"
)

// CleanupExpiredSessionsUseCase - сценарий очистки истекших сессий
type CleanupExpiredSessionsUseCase struct {
	sessionRepo session.Repository
	eventBus    EventBus
	batchSize   int
	logger      *zap.Logger
}

func NewCleanupExpiredSessionsUseCase(
	sessionRepo session.Repository,
	eventBus EventBus,
	batchSize int,
	logger *zap.Logger,
) *CleanupExpiredSessionsUseCase {
	if batchSize <= 0 {
		batchSize = 100
	}
	return &CleanupExpiredSessionsUseCase{
		sessionRepo: sessionRepo,
		eventBus:    eventBus,
		batchSize:   batchSize,
		logger:      logger,
	}
}

// CleanupExpiredSessionsResult - результат очистки
type CleanupExpiredSessionsResult struct {
	ExpiredFound  int
	ExpiredClosed int
	Errors        []error
}

func (uc *CleanupExpiredSessionsUseCase) Execute(ctx context.Context) (*CleanupExpiredSessionsResult, error) {
	result := &CleanupExpiredSessionsResult{}

	// 1. Находим истекшие сессии
	expiredSessions, err := uc.sessionRepo.FindExpired(ctx, uc.batchSize)
	if err != nil {
		return nil, fmt.Errorf("finding expired sessions: %w", err)
	}

	result.ExpiredFound = len(expiredSessions)

	// 2. Закрываем каждую истекшую сессию
	for _, sess := range expiredSessions {
		if err := sess.Expire(); err != nil {
			result.Errors = append(result.Errors, fmt.Errorf("session %d: %w", sess.ID(), err))
			continue
		}

		if err := uc.sessionRepo.Update(ctx, sess); err != nil {
			result.Errors = append(result.Errors, fmt.Errorf("session %d update: %w", sess.ID(), err))
			continue
		}

		// Публикуем событие об истечении
		for _, event := range sess.Events() {
			if err := uc.eventBus.Publish(ctx, event); err != nil {
				uc.logger.Error("failed to publish event",
					zap.String("event", event.EventName()),
					zap.Error(err),
				)
			}
		}
		sess.ClearEvents()

		result.ExpiredClosed++
	}

	return result, nil
}

// CleanupInactiveSessionsUseCase - сценарий очистки неактивных сессий
type CleanupInactiveSessionsUseCase struct {
	sessionRepo   session.Repository
	sessionConfig SessionConfig
	eventBus      EventBus
	batchSize     int
}

func NewCleanupInactiveSessionsUseCase(
	sessionRepo session.Repository,
	sessionConfig SessionConfig,
	eventBus EventBus,
	batchSize int,
) *CleanupInactiveSessionsUseCase {
	if batchSize <= 0 {
		batchSize = 100
	}
	return &CleanupInactiveSessionsUseCase{
		sessionRepo:   sessionRepo,
		sessionConfig: sessionConfig,
		eventBus:      eventBus,
		batchSize:     batchSize,
	}
}

// CleanupInactiveSessionsResult - результат очистки
type CleanupInactiveSessionsResult struct {
	InactiveFound  int
	InactiveClosed int
	Errors         []error
}

func (uc *CleanupInactiveSessionsUseCase) Execute(ctx context.Context) (*CleanupInactiveSessionsResult, error) {
	result := &CleanupInactiveSessionsResult{}

	// 1. Находим активные сессии
	activeSessions, err := uc.sessionRepo.FindActive(ctx, uc.batchSize)
	if err != nil {
		return nil, fmt.Errorf("finding active sessions: %w", err)
	}

	// 2. Проверяем каждую на неактивность
	for _, sess := range activeSessions {
		// Если сессия не активна по статусу, пропускаем
		if !sess.IsActive() {
			continue
		}

		// Проверяем время бездействия
		idleTime := time.Since(sess.LastActivity())
		if idleTime > uc.sessionConfig.IdleTimeout() {
			result.InactiveFound++

			reason := fmt.Sprintf("inactive for %v", idleTime)
			if err := sess.Close(reason); err != nil {
				result.Errors = append(result.Errors, fmt.Errorf("session %d: %w", sess.ID(), err))
				continue
			}

			if err := uc.sessionRepo.Update(ctx, sess); err != nil {
				result.Errors = append(result.Errors, fmt.Errorf("session %d update: %w", sess.ID(), err))
				continue
			}

			// Публикуем событие
			for _, event := range sess.Events() {
				uc.eventBus.Publish(ctx, event)
			}
			sess.ClearEvents()

			result.InactiveClosed++
		}
	}

	return result, nil
}
