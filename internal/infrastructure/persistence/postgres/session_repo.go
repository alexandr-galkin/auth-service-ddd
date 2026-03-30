package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"auth-service/internal/domain/session"
)

// SessionRepository - реализация репозитория сессий для PostgreSQL
type SessionRepository struct {
	db *pgxpool.Pool
}

// NewSessionRepository - создает новый репозиторий сессий
func NewSessionRepository(db *pgxpool.Pool) session.Repository {
	return &SessionRepository{
		db: db,
	}
}

// SessionModel - модель сессии для БД
type SessionModel struct {
	ID           uint64         `db:"id"`
	UserID       uint64         `db:"user_id"`
	Status       string         `db:"status"`
	UserAgent    string         `db:"user_agent"`
	IPAddress    string         `db:"ip_address"`
	ExpiresAt    time.Time      `db:"expires_at"`
	LastActivity time.Time      `db:"last_activity"`
	CreatedAt    time.Time      `db:"created_at"`
	UpdatedAt    time.Time      `db:"updated_at"`
	ClosedAt     sql.NullTime   `db:"closed_at"`
	ClosedReason sql.NullString `db:"closed_reason"`
}

// Save - сохраняет сессию
func (r *SessionRepository) Save(ctx context.Context, s *session.Session) (uint64, error) {
	if s.ID() == 0 {
		return r.create(ctx, s)
	}
	return s.ID(), r.Update(ctx, s)
}

// create - создание новой сессии
func (r *SessionRepository) create(ctx context.Context, s *session.Session) (uint64, error) {
	query := `
		INSERT INTO sessions (user_id, status, user_agent, ip_address, expires_at, last_activity, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id
	`

	var id uint64
	err := r.db.QueryRow(ctx, query,
		s.UserID(),
		s.Status(),
		s.UserAgent(),
		s.IPAddress(),
		s.ExpiresAt(),
		s.LastActivity(),
		s.CreatedAt(),
		s.UpdatedAt(),
	).Scan(&id)

	if err != nil {
		return 0, fmt.Errorf("creating session: %w", err)
	}

	return id, nil
}

// Update - обновление существующей сессии
func (r *SessionRepository) Update(ctx context.Context, s *session.Session) error {
	query := `
		UPDATE sessions 
		SET status = $1, expires_at = $2, last_activity = $3, updated_at = $4, 
		    closed_at = $5, closed_reason = $6
		WHERE id = $7
	`

	var closedAt sql.NullTime
	if s.ClosedAt() != nil {
		closedAt = sql.NullTime{Time: *s.ClosedAt(), Valid: true}
	}

	var closedReason sql.NullString
	if s.ClosedReason() != "" {
		closedReason = sql.NullString{String: s.ClosedReason(), Valid: true}
	}

	_, err := r.db.Exec(ctx, query,
		s.Status(),
		s.ExpiresAt(),
		s.LastActivity(),
		time.Now(),
		closedAt,
		closedReason,
		s.ID(),
	)

	if err != nil {
		return fmt.Errorf("updating session: %w", err)
	}

	return nil
}

// FindByID - поиск сессии по ID
func (r *SessionRepository) FindByID(ctx context.Context, id uint64) (*session.Session, error) {
	query := `
		SELECT id, user_id, status, user_agent, ip_address, expires_at, 
		       last_activity, created_at, updated_at, closed_at, closed_reason
		FROM sessions 
		WHERE id = $1
	`

	var model SessionModel

	err := r.db.QueryRow(ctx, query, id).Scan(
		&model.ID,
		&model.UserID,
		&model.Status,
		&model.UserAgent,
		&model.IPAddress,
		&model.ExpiresAt,
		&model.LastActivity,
		&model.CreatedAt,
		&model.UpdatedAt,
		&model.ClosedAt,
		&model.ClosedReason,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, session.ErrSessionNotFound
		}
		return nil, fmt.Errorf("finding session by id: %w", err)
	}

	return r.modelToDomain(model)
}

// FindByUserID - находит все сессии пользователя
func (r *SessionRepository) FindByUserID(ctx context.Context, userID uint64) ([]*session.Session, error) {
	query := `
		SELECT id, user_id, status, user_agent, ip_address, expires_at, 
		       last_activity, created_at, updated_at, closed_at, closed_reason
		FROM sessions 
		WHERE user_id = $1
		ORDER BY created_at DESC
	`

	rows, err := r.db.Query(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("finding sessions by user: %w", err)
	}
	defer rows.Close()

	var sessions []*session.Session
	for rows.Next() {
		var model SessionModel

		if err := rows.Scan(
			&model.ID,
			&model.UserID,
			&model.Status,
			&model.UserAgent,
			&model.IPAddress,
			&model.ExpiresAt,
			&model.LastActivity,
			&model.CreatedAt,
			&model.UpdatedAt,
			&model.ClosedAt,
			&model.ClosedReason,
		); err != nil {
			return nil, fmt.Errorf("scanning session: %w", err)
		}

		s, err := r.modelToDomain(model)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}

	return sessions, rows.Err()
}

// FindActiveByUserID - находит активные сессии пользователя
func (r *SessionRepository) FindActiveByUserID(ctx context.Context, userID uint64) ([]*session.Session, error) {
	query := `
		SELECT id, user_id, status, user_agent, ip_address, expires_at, 
		       last_activity, created_at, updated_at, closed_at, closed_reason
		FROM sessions 
		WHERE user_id = $1 AND status = 'active' AND closed_at IS NULL
		ORDER BY created_at DESC
	`

	rows, err := r.db.Query(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("finding active sessions: %w", err)
	}
	defer rows.Close()

	var sessions []*session.Session
	for rows.Next() {
		var model SessionModel

		if err := rows.Scan(
			&model.ID,
			&model.UserID,
			&model.Status,
			&model.UserAgent,
			&model.IPAddress,
			&model.ExpiresAt,
			&model.LastActivity,
			&model.CreatedAt,
			&model.UpdatedAt,
			&model.ClosedAt,
			&model.ClosedReason,
		); err != nil {
			return nil, fmt.Errorf("scanning session: %w", err)
		}

		s, err := r.modelToDomain(model)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}

	return sessions, rows.Err()
}

// FindActive - находит все активные сессии (для cleanup)
func (r *SessionRepository) FindActive(ctx context.Context, limit int) ([]*session.Session, error) {
	query := `
		SELECT id, user_id, status, user_agent, ip_address, expires_at, 
		       last_activity, created_at, updated_at, closed_at, closed_reason
		FROM sessions 
		WHERE status = 'active' AND closed_at IS NULL
		ORDER BY last_activity ASC
		LIMIT $1
	`

	rows, err := r.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("finding active sessions: %w", err)
	}
	defer rows.Close()

	var sessions []*session.Session
	for rows.Next() {
		var model SessionModel

		if err := rows.Scan(
			&model.ID,
			&model.UserID,
			&model.Status,
			&model.UserAgent,
			&model.IPAddress,
			&model.ExpiresAt,
			&model.LastActivity,
			&model.CreatedAt,
			&model.UpdatedAt,
			&model.ClosedAt,
			&model.ClosedReason,
		); err != nil {
			return nil, fmt.Errorf("scanning session: %w", err)
		}

		s, err := r.modelToDomain(model)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}

	return sessions, rows.Err()
}

// FindExpired - находит истекшие сессии
func (r *SessionRepository) FindExpired(ctx context.Context, limit int) ([]*session.Session, error) {
	query := `
		SELECT id, user_id, status, user_agent, ip_address, expires_at, 
		       last_activity, created_at, updated_at, closed_at, closed_reason
		FROM sessions 
		WHERE status = 'active' AND closed_at IS NULL AND expires_at < NOW()
		ORDER BY expires_at ASC
		LIMIT $1
	`

	rows, err := r.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("finding expired sessions: %w", err)
	}
	defer rows.Close()

	var sessions []*session.Session
	for rows.Next() {
		var model SessionModel

		if err := rows.Scan(
			&model.ID,
			&model.UserID,
			&model.Status,
			&model.UserAgent,
			&model.IPAddress,
			&model.ExpiresAt,
			&model.LastActivity,
			&model.CreatedAt,
			&model.UpdatedAt,
			&model.ClosedAt,
			&model.ClosedReason,
		); err != nil {
			return nil, fmt.Errorf("scanning session: %w", err)
		}

		s, err := r.modelToDomain(model)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}

	return sessions, rows.Err()
}

// ExistsActiveByUserID - проверяет, есть ли у пользователя активные сессии
func (r *SessionRepository) ExistsActiveByUserID(ctx context.Context, userID uint64) (bool, error) {
	query := `
		SELECT EXISTS(
			SELECT 1 FROM sessions 
			WHERE user_id = $1 AND status = 'active' AND closed_at IS NULL
		)
	`

	var exists bool
	err := r.db.QueryRow(ctx, query, userID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("checking active sessions: %w", err)
	}

	return exists, nil
}

// DeleteByUserID - удаляет все сессии пользователя (мягкое удаление)
func (r *SessionRepository) DeleteByUserID(ctx context.Context, userID uint64) error {
	query := `
		UPDATE sessions 
		SET status = 'closed', closed_at = $1, closed_reason = 'deleted_by_admin', updated_at = $1
		WHERE user_id = $2 AND closed_at IS NULL
	`

	_, err := r.db.Exec(ctx, query, time.Now(), userID)
	if err != nil {
		return fmt.Errorf("deleting user sessions: %w", err)
	}

	return nil
}

// DeleteExpired - удаляет все истекшие сессии (hard delete)
func (r *SessionRepository) DeleteExpired(ctx context.Context) (int64, error) {
	query := `DELETE FROM sessions WHERE expires_at < NOW()`

	result, err := r.db.Exec(ctx, query)
	if err != nil {
		return 0, fmt.Errorf("deleting expired sessions: %w", err)
	}

	return result.RowsAffected(), nil
}

// CountByUserID - считает количество сессий пользователя
func (r *SessionRepository) CountByUserID(ctx context.Context, userID uint64) (int64, error) {
	query := `SELECT COUNT(*) FROM sessions WHERE user_id = $1`

	var count int64
	err := r.db.QueryRow(ctx, query, userID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("counting user sessions: %w", err)
	}

	return count, nil
}

// CountActive - считает количество активных сессий
func (r *SessionRepository) CountActive(ctx context.Context) (int64, error) {
	query := `SELECT COUNT(*) FROM sessions WHERE status = 'active' AND closed_at IS NULL`

	var count int64
	err := r.db.QueryRow(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("counting active sessions: %w", err)
	}

	return count, nil
}

// modelToDomain - конвертирует модель БД в доменный объект
func (r *SessionRepository) modelToDomain(model SessionModel) (*session.Session, error) {
	var closed *time.Time
	if model.ClosedAt.Valid {
		closed = &model.ClosedAt.Time
	}

	var closedReason string
	if model.ClosedReason.Valid {
		closedReason = model.ClosedReason.String
	}

	return session.ReconstructSession(
		model.ID,
		model.UserID,
		model.Status,
		model.UserAgent,
		model.IPAddress,
		model.ExpiresAt,
		model.LastActivity,
		model.CreatedAt,
		model.UpdatedAt,
		closed,
		closedReason,
	)
}

// CountAll - возвращает общее количество сессий (включая закрытые)
func (r *SessionRepository) CountAll(ctx context.Context) (int64, error) {
	query := `SELECT COUNT(*) FROM sessions`

	var count int64
	err := r.db.QueryRow(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("counting all sessions: %w", err)
	}

	return count, nil
}
