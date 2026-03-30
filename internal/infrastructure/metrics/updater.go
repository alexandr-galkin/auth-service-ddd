package metrics

import (
	"context"
	"time"

	"auth-service/internal/domain/session"
	"auth-service/internal/domain/user"

	"go.uber.org/zap"
)

// MetricsUpdater - автоматическое обновление метрик в фоне
type MetricsUpdater struct {
	metrics     *Metrics
	userRepo    user.Repository
	sessionRepo session.Repository
	logger      *zap.Logger
	stopCh      chan struct{}
}

// NewMetricsUpdater - создает updater метрик
func NewMetricsUpdater(
	metrics *Metrics,
	userRepo user.Repository,
	sessionRepo session.Repository,
	logger *zap.Logger,
) *MetricsUpdater {
	return &MetricsUpdater{
		metrics:     metrics,
		userRepo:    userRepo,
		sessionRepo: sessionRepo,
		logger:      logger,
		stopCh:      make(chan struct{}),
	}
}

// Start - запускает фоновое обновление
func (u *MetricsUpdater) Start(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second) // каждые 30 секунд

	go func() {
		for {
			select {
			case <-ticker.C:
				u.updateMetrics(ctx)
			case <-u.stopCh:
				ticker.Stop()
				return
			case <-ctx.Done():
				ticker.Stop()
				return
			}
		}
	}()

	u.logger.Info("metrics updater started (interval: 30s)")
}

// Stop - останавливает обновление
func (u *MetricsUpdater) Stop() {
	close(u.stopCh)
	u.logger.Info("metrics updater stopped")
}

// updateMetrics - обновляет метрики
func (u *MetricsUpdater) updateMetrics(ctx context.Context) {
	// Обновляем пользователей
	total, err := u.userRepo.Count(ctx)
	if err == nil {
		u.metrics.UsersTotal.Set(float64(total))
	}

	active, err := u.userRepo.CountByStatus(ctx, "active")
	if err == nil {
		u.metrics.UsersActive.Set(float64(active))
	}

	pending, err := u.userRepo.CountByStatus(ctx, "pending")
	if err == nil {
		u.metrics.UsersPending.Set(float64(pending))
	}

	disabled, err := u.userRepo.CountByStatus(ctx, "disabled")
	if err == nil {
		u.metrics.UsersDisabled.Set(float64(disabled))
	}

	banned, err := u.userRepo.CountByStatus(ctx, "banned")
	if err == nil {
		u.metrics.UsersBanned.Set(float64(banned))
	}

	// Обновляем сессии
	sessionsActive, err := u.sessionRepo.CountActive(ctx)
	if err == nil {
		u.metrics.SessionsActive.Set(float64(sessionsActive))
	}

	sessionsTotal, err := u.sessionRepo.CountAll(ctx)
	if err == nil {
		u.metrics.SessionsTotal.Set(float64(sessionsTotal))
	}
}
