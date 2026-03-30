package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"auth-service/internal/domain/user"
)

// UserRepository - реализация репозитория пользователей для PostgreSQL
type UserRepository struct {
	db *pgxpool.Pool
}

// NewUserRepository - создает новый репозиторий пользователей
func NewUserRepository(db *pgxpool.Pool) user.Repository {
	return &UserRepository{
		db: db,
	}
}

// UserModel - модель пользователя для БД
type UserModel struct {
	ID          uint64       `db:"id"`
	Email       string       `db:"email"`
	Name        string       `db:"name"`
	Password    string       `db:"password"`
	Role        string       `db:"role"`
	Status      string       `db:"status"`
	LastLoginAt sql.NullTime `db:"last_login_at"`
	CreatedAt   time.Time    `db:"created_at"`
	UpdatedAt   time.Time    `db:"updated_at"`
	DeletedAt   sql.NullTime `db:"deleted_at"`
}

// Save - сохраняет пользователя и возвращает ID
func (r *UserRepository) Save(ctx context.Context, u *user.User) (uint64, error) {
	if u.ID() == 0 {
		return r.create(ctx, u)
	}
	return u.ID(), r.update(ctx, u)
}

// create - создание нового пользователя
func (r *UserRepository) create(ctx context.Context, u *user.User) (uint64, error) {
	query := `
		INSERT INTO users (email, name, password, role, status, last_login_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id
	`

	var lastLoginAt sql.NullTime
	if u.LastLoginAt() != nil {
		lastLoginAt = sql.NullTime{Time: *u.LastLoginAt(), Valid: true}
	}

	var id uint64
	err := r.db.QueryRow(ctx, query,
		u.Email(),
		u.Name(),
		u.PasswordHash(),
		u.Role(),
		u.Status(),
		lastLoginAt,
		u.CreatedAt(),
		u.UpdatedAt(),
	).Scan(&id)

	if err != nil {
		return 0, fmt.Errorf("creating user: %w", err)
	}

	return id, nil
}

// update - обновление существующего пользователя
func (r *UserRepository) update(ctx context.Context, u *user.User) error {
	query := `
		UPDATE users 
		SET email = $1, name = $2, password = $3, role = $4, 
		    status = $5, last_login_at = $6, updated_at = $7
		WHERE id = $8
	`

	var lastLoginAt sql.NullTime
	if u.LastLoginAt() != nil {
		lastLoginAt = sql.NullTime{Time: *u.LastLoginAt(), Valid: true}
	}

	_, err := r.db.Exec(ctx, query,
		u.Email(),
		u.Name(),
		u.PasswordHash(),
		u.Role(),
		u.Status(),
		lastLoginAt,
		time.Now(),
		u.ID(),
	)

	if err != nil {
		return fmt.Errorf("updating user: %w", err)
	}

	return nil
}

// FindByID - поиск пользователя по ID
func (r *UserRepository) FindByID(ctx context.Context, id uint64) (*user.User, error) {
	query := `
		SELECT id, email, name, password, role, status, last_login_at, created_at, updated_at, deleted_at
		FROM users 
		WHERE id = $1
	`

	var model UserModel
	var lastLoginAt sql.NullTime
	var deletedAt sql.NullTime

	err := r.db.QueryRow(ctx, query, id).Scan(
		&model.ID,
		&model.Email,
		&model.Name,
		&model.Password,
		&model.Role,
		&model.Status,
		&lastLoginAt,
		&model.CreatedAt,
		&model.UpdatedAt,
		&deletedAt,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, user.ErrUserNotFound
		}
		return nil, fmt.Errorf("finding user by id: %w", err)
	}

	return r.modelToDomain(model, lastLoginAt, deletedAt)
}

// FindByEmail - поиск пользователя по email
// FindByEmail - поиск пользователя по email
func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*user.User, error) {
	query := `
		SELECT id, email, name, password, role, status, last_login_at, created_at, updated_at, deleted_at
		FROM users 
		WHERE email = $1
	`

	var model UserModel
	var lastLoginAt sql.NullTime
	var deletedAt sql.NullTime

	fmt.Printf("Finding user by email: %s\n", email) // временное логирование

	err := r.db.QueryRow(ctx, query, email).Scan(
		&model.ID,
		&model.Email,
		&model.Name,
		&model.Password,
		&model.Role,
		&model.Status,
		&lastLoginAt,
		&model.CreatedAt,
		&model.UpdatedAt,
		&deletedAt,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			fmt.Printf("User not found: %s\n", email)
			return nil, user.ErrUserNotFound
		}
		fmt.Printf("Error finding user: %v\n", err)
		return nil, fmt.Errorf("finding user by email: %w", err)
	}

	fmt.Printf("User found: ID=%d, Email=%s, Status=%s, Role=%s\n",
		model.ID, model.Email, model.Status, model.Role)

	return r.modelToDomain(model, lastLoginAt, deletedAt)
}

// FindAll - возвращает всех пользователей с пагинацией
func (r *UserRepository) FindAll(ctx context.Context, limit, offset int) ([]*user.User, error) {
	query := `
		SELECT id, email, name, password, role, status, last_login_at, created_at, updated_at, deleted_at
		FROM users 
		WHERE deleted_at IS NULL
		ORDER BY id
		LIMIT $1 OFFSET $2
	`

	rows, err := r.db.Query(ctx, query, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("finding all users: %w", err)
	}
	defer rows.Close()

	var users []*user.User
	for rows.Next() {
		var model UserModel
		var lastLoginAt sql.NullTime
		var deletedAt sql.NullTime

		if err := rows.Scan(
			&model.ID,
			&model.Email,
			&model.Name,
			&model.Password,
			&model.Role,
			&model.Status,
			&lastLoginAt,
			&model.CreatedAt,
			&model.UpdatedAt,
			&deletedAt,
		); err != nil {
			return nil, fmt.Errorf("scanning user: %w", err)
		}

		u, err := r.modelToDomain(model, lastLoginAt, deletedAt)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}

	return users, rows.Err()
}

// FindActive - возвращает активных пользователей
func (r *UserRepository) FindActive(ctx context.Context, limit, offset int) ([]*user.User, error) {
	query := `
		SELECT id, email, name, password, role, status, last_login_at, created_at, updated_at, deleted_at
		FROM users 
		WHERE status = 'active' AND deleted_at IS NULL
		ORDER BY id
		LIMIT $1 OFFSET $2
	`

	rows, err := r.db.Query(ctx, query, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("finding active users: %w", err)
	}
	defer rows.Close()

	var users []*user.User
	for rows.Next() {
		var model UserModel
		var lastLoginAt sql.NullTime
		var deletedAt sql.NullTime

		if err := rows.Scan(
			&model.ID,
			&model.Email,
			&model.Name,
			&model.Password,
			&model.Role,
			&model.Status,
			&lastLoginAt,
			&model.CreatedAt,
			&model.UpdatedAt,
			&deletedAt,
		); err != nil {
			return nil, fmt.Errorf("scanning user: %w", err)
		}

		u, err := r.modelToDomain(model, lastLoginAt, deletedAt)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}

	return users, rows.Err()
}

// FindByRole - возвращает пользователей с определенной ролью
func (r *UserRepository) FindByRole(ctx context.Context, role string, limit, offset int) ([]*user.User, error) {
	query := `
		SELECT id, email, name, password, role, status, last_login_at, created_at, updated_at, deleted_at
		FROM users 
		WHERE role = $1 AND deleted_at IS NULL
		ORDER BY id
		LIMIT $2 OFFSET $3
	`

	rows, err := r.db.Query(ctx, query, role, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("finding users by role: %w", err)
	}
	defer rows.Close()

	var users []*user.User
	for rows.Next() {
		var model UserModel
		var lastLoginAt sql.NullTime
		var deletedAt sql.NullTime

		if err := rows.Scan(
			&model.ID,
			&model.Email,
			&model.Name,
			&model.Password,
			&model.Role,
			&model.Status,
			&lastLoginAt,
			&model.CreatedAt,
			&model.UpdatedAt,
			&deletedAt,
		); err != nil {
			return nil, fmt.Errorf("scanning user: %w", err)
		}

		u, err := r.modelToDomain(model, lastLoginAt, deletedAt)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}

	return users, rows.Err()
}

// FindByStatus - возвращает пользователей с определенным статусом
func (r *UserRepository) FindByStatus(ctx context.Context, status string, limit, offset int) ([]*user.User, error) {
	query := `
		SELECT id, email, name, password, role, status, last_login_at, created_at, updated_at, deleted_at
		FROM users 
		WHERE status = $1 AND deleted_at IS NULL
		ORDER BY id
		LIMIT $2 OFFSET $3
	`

	rows, err := r.db.Query(ctx, query, status, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("finding users by status: %w", err)
	}
	defer rows.Close()

	var users []*user.User
	for rows.Next() {
		var model UserModel
		var lastLoginAt sql.NullTime
		var deletedAt sql.NullTime

		if err := rows.Scan(
			&model.ID,
			&model.Email,
			&model.Name,
			&model.Password,
			&model.Role,
			&model.Status,
			&lastLoginAt,
			&model.CreatedAt,
			&model.UpdatedAt,
			&deletedAt,
		); err != nil {
			return nil, fmt.Errorf("scanning user: %w", err)
		}

		u, err := r.modelToDomain(model, lastLoginAt, deletedAt)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}

	return users, rows.Err()
}

// ExistsByEmail - проверяет существование email
func (r *UserRepository) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1 AND deleted_at IS NULL)`

	var exists bool
	err := r.db.QueryRow(ctx, query, email).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("checking email existence: %w", err)
	}

	return exists, nil
}

// ExistsByID - проверяет существование пользователя
func (r *UserRepository) ExistsByID(ctx context.Context, id uint64) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL)`

	var exists bool
	err := r.db.QueryRow(ctx, query, id).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("checking user existence: %w", err)
	}

	return exists, nil
}

// Count - возвращает общее количество пользователей
func (r *UserRepository) Count(ctx context.Context) (int64, error) {
	query := `SELECT COUNT(*) FROM users WHERE deleted_at IS NULL`

	var count int64
	err := r.db.QueryRow(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("counting users: %w", err)
	}

	return count, nil
}

// CountByStatus - возвращает количество пользователей по статусу
func (r *UserRepository) CountByStatus(ctx context.Context, status string) (int64, error) {
	query := `SELECT COUNT(*) FROM users WHERE status = $1 AND deleted_at IS NULL`

	var count int64
	err := r.db.QueryRow(ctx, query, status).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("counting users by status: %w", err)
	}

	return count, nil
}

// Delete - мягкое удаление пользователя
func (r *UserRepository) Delete(ctx context.Context, id uint64) error {
	query := `UPDATE users SET deleted_at = $1, updated_at = $1 WHERE id = $2`

	_, err := r.db.Exec(ctx, query, time.Now(), id)
	if err != nil {
		return fmt.Errorf("deleting user: %w", err)
	}

	return nil
}

// HardDelete - жесткое удаление пользователя
func (r *UserRepository) HardDelete(ctx context.Context, id uint64) error {
	query := `DELETE FROM users WHERE id = $1`

	_, err := r.db.Exec(ctx, query, id)
	if err != nil {
		return fmt.Errorf("hard deleting user: %w", err)
	}

	return nil
}

// Update - обновление существующего пользователя
func (r *UserRepository) Update(ctx context.Context, u *user.User) error {
	query := `
		UPDATE users 
		SET email = $1, name = $2, password = $3, role = $4, 
		    status = $5, last_login_at = $6, updated_at = $7
		WHERE id = $8
	`

	var lastLoginAt sql.NullTime
	if u.LastLoginAt() != nil {
		lastLoginAt = sql.NullTime{Time: *u.LastLoginAt(), Valid: true}
	}

	_, err := r.db.Exec(ctx, query,
		u.Email(),
		u.Name(),
		u.PasswordHash(),
		u.Role(),
		u.Status(),
		lastLoginAt,
		time.Now(),
		u.ID(),
	)

	if err != nil {
		return fmt.Errorf("updating user: %w", err)
	}

	return nil
}

// modelToDomain - конвертирует модель БД в доменный объект
func (r *UserRepository) modelToDomain(model UserModel, lastLoginAt, deletedAt sql.NullTime) (*user.User, error) {
	var lastLogin *time.Time
	if lastLoginAt.Valid {
		lastLogin = &lastLoginAt.Time
	}

	var deleted *time.Time
	if deletedAt.Valid {
		deleted = &deletedAt.Time
	}

	fmt.Printf("Reconstructing user: ID=%d, Email=%s, Role=%s, Status=%s\n",
		model.ID, model.Email, model.Role, model.Status)

	// Правильный порядок аргументов:
	// ReconstructUser(id, email, name, passwordHash, role, status, lastLoginAt, createdAt, updatedAt, deletedAt)
	return user.ReconstructUser(
		model.ID,        // id
		model.Email,     // email
		model.Name,      // name
		model.Password,  // passwordHash
		model.Role,      // role ← здесь role
		model.Status,    // status ← здесь status
		lastLogin,       // lastLoginAt
		model.CreatedAt, // createdAt
		model.UpdatedAt, // updatedAt
		deleted,         // deletedAt
	)
}
