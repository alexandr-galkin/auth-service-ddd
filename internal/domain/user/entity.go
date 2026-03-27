package user

import (
	"errors"
	"time"
)

// User - агрегат (корень агрегации)
type User struct {
	id           UserID
	email        Email
	name         string
	passwordHash PasswordHash
	status       UserStatus
	role         UserRole
	lastLoginAt  *time.Time
	createdAt    time.Time
	updatedAt    time.Time
	deletedAt    *time.Time

	// Domain Events
	events []DomainEvent
}

// NewUser - создание нового пользователя (конструктор)
// NewUser - создание нового пользователя
func NewUser(email string, plainPassword string, name string, passwordHasher PasswordHasher) (*User, error) {
	// Валидация email
	emailVO, err := NewEmail(email)
	if err != nil {
		return nil, err
	}

	// Валидация имени
	if name == "" {
		return nil, errors.New("name cannot be empty")
	}

	// Проверка пароля
	if err := ValidatePassword(plainPassword); err != nil {
		return nil, err
	}

	// Хеширование пароля
	hashedPassword, err := passwordHasher.Hash(plainPassword)
	if err != nil {
		return nil, err
	}

	passwordHashVO, err := NewPasswordHash(hashedPassword)
	if err != nil {
		return nil, err
	}

	now := time.Now()

	user := &User{
		id:           GenerateUserID(),
		email:        emailVO,
		name:         name,
		passwordHash: passwordHashVO,
		status:       UserStatusPending(),
		role:         UserRoleUser(),
		lastLoginAt:  nil,
		createdAt:    now,
		updatedAt:    now,
		deletedAt:    nil,
		events:       []DomainEvent{},
	}

	// Добавляем событие создания
	user.addEvent(NewUserCreatedEvent(user))

	return user, nil
}

// ReconstructUser - восстановление пользователя из БД (для репозитория)
func ReconstructUser(
	id uint64,
	email string,
	name string,
	passwordHash string,
	status string,
	role string,
	lastLoginAt *time.Time,
	createdAt time.Time,
	updatedAt time.Time,
	deletedAt *time.Time,
) (*User, error) {
	userID, err := NewUserID(id)
	if err != nil {
		return nil, err
	}

	emailVO, err := NewEmail(email)
	if err != nil {
		return nil, err
	}

	passwordHashVO, err := NewPasswordHash(passwordHash)
	if err != nil {
		return nil, err
	}

	statusVO, err := NewUserStatus(status)
	if err != nil {
		return nil, err
	}

	roleVO, err := NewUserRole(role)
	if err != nil {
		return nil, err
	}

	return &User{
		id:           userID,
		email:        emailVO,
		passwordHash: passwordHashVO,
		status:       statusVO,
		role:         roleVO,
		lastLoginAt:  lastLoginAt,
		createdAt:    createdAt,
		updatedAt:    updatedAt,
		deletedAt:    deletedAt,
		events:       []DomainEvent{}, // При восстановлении события не генерируем
	}, nil
}

// Getters (только для чтения)
func (u *User) ID() uint64 {
	return u.id.value
}

func (u *User) Email() string {
	return u.email.value
}

func (u *User) Name() string {
	return u.name
}

func (u *User) PasswordHash() string {
	return u.passwordHash.value
}

func (u *User) Status() string {
	return u.status.value
}

func (u *User) Role() string {
	return u.role.value
}

func (u *User) LastLoginAt() *time.Time {
	return u.lastLoginAt
}

func (u *User) CreatedAt() time.Time {
	return u.createdAt
}

func (u *User) UpdatedAt() time.Time {
	return u.updatedAt
}

func (u *User) IsDeleted() bool {
	return u.deletedAt != nil
}

// Бизнес-методы

// ChangeEmail - изменение email
func (u *User) ChangeEmail(newEmail string) error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if u.status.value == "banned" {
		return ErrUserBanned
	}

	emailVO, err := NewEmail(newEmail)
	if err != nil {
		return err
	}

	if u.email.Equals(emailVO) {
		return errors.New("new email is the same as current")
	}

	oldEmail := u.email
	u.email = emailVO
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserEmailChangedEvent(u, oldEmail.value, newEmail))

	return nil
}

func (u *User) ChangeName(newName string) error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if newName == "" {
		return errors.New("name cannot be empty")
	}

	if len(newName) > 100 {
		return errors.New("name too long (max 100 characters)")
	}

	u.name = newName
	u.updatedAt = time.Now()

	u.addEvent(NewUserUpdatedEvent(u))

	return nil
}

type UserUpdatedEvent struct {
	BaseEvent
}

func NewUserUpdatedEvent(u *User) UserUpdatedEvent {
	return UserUpdatedEvent{
		BaseEvent: BaseEvent{
			aggregateID: u.ID(),
			Timestamp:   time.Now(),
		},
	}
}

func (e UserUpdatedEvent) EventName() string {
	return "user.updated"
}

// Добавьте метод IsNew для проверки нового пользователя
func (u *User) IsNew() bool {
	return u.id.IsZero()
}

// ChangePassword - изменение пароля
func (u *User) ChangePassword(oldPlainPassword, newPlainPassword string, passwordHasher PasswordHasher) error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if u.status.value == "banned" {
		return ErrUserBanned
	}

	// Проверяем старый пароль
	if !passwordHasher.Verify(oldPlainPassword, u.passwordHash.value) {
		return ErrInvalidPassword
	}

	// Валидируем новый пароль
	if err := ValidatePassword(newPlainPassword); err != nil {
		return err
	}

	// Хешируем новый пароль
	newHash, err := passwordHasher.Hash(newPlainPassword)
	if err != nil {
		return err
	}

	passwordHashVO, err := NewPasswordHash(newHash)
	if err != nil {
		return err
	}

	u.passwordHash = passwordHashVO
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserPasswordChangedEvent(u))

	return nil
}

// ResetPassword - сброс пароля (без проверки старого)
func (u *User) ResetPassword(newPlainPassword string, passwordHasher PasswordHasher) error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	// Валидируем новый пароль
	if err := ValidatePassword(newPlainPassword); err != nil {
		return err
	}

	// Хешируем новый пароль
	newHash, err := passwordHasher.Hash(newPlainPassword)
	if err != nil {
		return err
	}

	passwordHashVO, err := NewPasswordHash(newHash)
	if err != nil {
		return err
	}

	u.passwordHash = passwordHashVO
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserPasswordResetEvent(u))

	return nil
}

// Verify - подтверждение email
func (u *User) Verify() error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if u.status.value == "active" {
		return errors.New("user already verified")
	}

	if u.status.value != "pending" {
		return errors.New("only pending users can be verified")
	}

	u.status = UserStatusActive()
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserVerifiedEvent(u))

	return nil
}

// Disable - отключение пользователя (мягкое удаление)
func (u *User) Disable() error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if u.status.value == "disabled" {
		return errors.New("user already disabled")
	}

	if u.role.IsAdmin() {
		return ErrCannotDisableAdmin
	}

	u.status = UserStatusDisabled()
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserDisabledEvent(u))

	return nil
}

// Enable - включение пользователя
func (u *User) Enable() error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if u.status.value != "disabled" {
		return errors.New("only disabled users can be enabled")
	}

	u.status = UserStatusActive()
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserEnabledEvent(u))

	return nil
}

// Ban - блокировка пользователя
func (u *User) Ban(reason string, bannedBy UserID) error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if u.status.value == "banned" {
		return errors.New("user already banned")
	}

	if u.role.IsAdmin() {
		return ErrCannotBanAdmin
	}

	u.status = UserStatusBanned()
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserBannedEvent(u, reason, bannedBy))

	return nil
}

// Unban - разблокировка пользователя
func (u *User) Unban() error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if u.status.value != "banned" {
		return errors.New("only banned users can be unbanned")
	}

	u.status = UserStatusActive()
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserUnbannedEvent(u))

	return nil
}

// ChangeRole - изменение роли
func (u *User) ChangeRole(newRole string, performedBy UserID) error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	// Нельзя менять роль у удаленного пользователя
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	roleVO, err := NewUserRole(newRole)
	if err != nil {
		return err
	}

	if u.role.value == roleVO.value {
		return errors.New("new role is the same as current")
	}

	// Нельзя понижать admin (защита)
	if u.role.IsAdmin() && roleVO.value != "admin" {
		return ErrCannotDemoteAdmin
	}

	oldRole := u.role
	u.role = roleVO
	u.updatedAt = time.Now()

	// Добавляем событие
	u.addEvent(NewUserRoleChangedEvent(u, oldRole.value, newRole, performedBy))

	return nil
}

// RecordLogin - запись времени последнего входа
func (u *User) RecordLogin() error {
	if u.IsDeleted() {
		return ErrUserDeleted
	}

	if !u.status.CanLogin() {
		return errors.New("user cannot login: status is " + u.status.value)
	}

	now := time.Now()
	u.lastLoginAt = &now
	u.updatedAt = now

	// Добавляем событие
	u.addEvent(NewUserLoggedInEvent(u))

	return nil
}

// Delete - мягкое удаление пользователя
func (u *User) Delete() error {
	if u.IsDeleted() {
		return errors.New("user already deleted")
	}

	if u.role.IsAdmin() {
		return ErrCannotDeleteAdmin
	}

	now := time.Now()
	u.deletedAt = &now
	u.updatedAt = now
	u.status = UserStatusDisabled()

	// Добавляем событие
	u.addEvent(NewUserDeletedEvent(u))

	return nil
}

// VerifyPassword - проверка пароля (для аутентификации)
func (u *User) VerifyPassword(plainPassword string, passwordHasher PasswordHasher) bool {
	if u.IsDeleted() {
		return false
	}

	if !u.status.CanLogin() {
		return false
	}

	return passwordHasher.Verify(plainPassword, u.passwordHash.value)
}

// IsActive - активен ли пользователь
func (u *User) IsActive() bool {
	return !u.IsDeleted() && u.status.IsActive()
}

// CanPerformAction - проверка, может ли пользователь выполнить действие
func (u *User) CanPerformAction(requiredRole UserRole) bool {
	if u.IsDeleted() {
		return false
	}

	if !u.status.IsActive() {
		return false
	}

	return u.role.HasPermission(requiredRole)
}

// Domain Events
func (u *User) addEvent(event DomainEvent) {
	u.events = append(u.events, event)
}

func (u *User) Events() []DomainEvent {
	return u.events
}

func (u *User) ClearEvents() {
	u.events = []DomainEvent{}
}

func (u *User) CanLogin() bool {
	return u.status.value == "active" || u.status.value == "pending"
}

// Вспомогательные функции

// ValidatePassword - валидация пароля (бизнес-правила)
func ValidatePassword(password string) error {
	if password == "" {
		return errors.New("password cannot be empty")
	}

	if len(password) < 8 {
		return errors.New("password must be at least 8 characters long")
	}

	if len(password) > 72 {
		return errors.New("password too long (max 72 characters for bcrypt)")
	}

	// Проверка сложности пароля
	hasUpper := false
	hasLower := false
	hasNumber := false
	hasSpecial := false

	for _, char := range password {
		switch {
		case char >= 'A' && char <= 'Z':
			hasUpper = true
		case char >= 'a' && char <= 'z':
			hasLower = true
		case char >= '0' && char <= '9':
			hasNumber = true
		case char >= '!' && char <= '/', char >= ':' && char <= '@', char >= '[' && char <= '`', char >= '{' && char <= '~':
			hasSpecial = true
		}
	}

	if !hasUpper {
		return errors.New("password must contain at least one uppercase letter")
	}
	if !hasLower {
		return errors.New("password must contain at least one lowercase letter")
	}
	if !hasNumber {
		return errors.New("password must contain at least one number")
	}
	if !hasSpecial {
		return errors.New("password must contain at least one special character")
	}

	return nil
}

// PasswordHasher - интерфейс для хеширования паролей (будет реализован в infrastructure)
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(password, hash string) bool
}
