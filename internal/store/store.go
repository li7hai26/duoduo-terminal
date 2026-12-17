package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"duoduo-terminal/internal/model"
)

// Store wraps the GORM database handle and provides typed CRUD operations.
type Store struct {
	DB *gorm.DB
}

// DashboardStats summarizes system-wide counts for the dashboard view.
type DashboardStats struct {
	TotalAssets            int64 `json:"total_assets"`
	SSHAssets              int64 `json:"ssh_assets"`
	VNCAssets              int64 `json:"vnc_assets"`
	RDPAssets              int64 `json:"rdp_assets"`
	SSHGateways            int64 `json:"ssh_gateways"`
	SecurityGateways       int64 `json:"security_gateways"`
	OnlineSecurityGateways int64 `json:"online_security_gateways"`
	ActiveSessions         int64 `json:"active_sessions"`
	TotalSessions          int64 `json:"total_sessions"`
	TotalCommands          int64 `json:"total_commands"`
}

// New opens the SQLite database at dbPath and runs AutoMigrate for all models.
func New(dbPath string) (*Store, error) {
	if dbPath != "" && dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(dbPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, err
			}
		}
	}

	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, err
	}

	if err := db.AutoMigrate(
		&model.User{},
		&model.Credential{},
		&model.SSHGateway{},
		&model.SecurityGateway{},
		&model.Asset{},
		&model.Session{},
		&model.AuditCommand{},
		&model.LoginLog{},
	); err != nil {
		return nil, err
	}

	return &Store{DB: db}, nil
}

// Close closes the underlying SQL database connection.
func (s *Store) Close() error {
	sqlDB, err := s.DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// EnsureAdmin creates an initial admin user if no user with the given username exists.
func (s *Store) EnsureAdmin(username, password string) error {
	_, err := s.GetUserByUsername(username)
	if err == nil {
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	admin := &model.User{
		ID:           uuid.NewString(),
		Username:     username,
		PasswordHash: string(hash),
		DisplayName:  "Administrator",
		Role:         model.RoleAdmin,
		Enabled:      true,
	}
	return s.CreateUser(admin)
}

// --- Users ---

func (s *Store) GetUserByUsername(username string) (*model.User, error) {
	var u model.User
	if err := s.DB.Where("username = ?", username).First(&u).Error; err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) GetUserByID(id string) (*model.User, error) {
	var u model.User
	if err := s.DB.First(&u, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) ListUsers() ([]model.User, error) {
	var users []model.User
	if err := s.DB.Order("created_at asc").Find(&users).Error; err != nil {
		return nil, err
	}
	return users, nil
}

func (s *Store) CreateUser(u *model.User) error {
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	if u.Role == "" {
		u.Role = model.RoleOperator
	}
	return s.DB.Create(u).Error
}

func (s *Store) UpdateUser(u *model.User) error {
	return s.DB.Save(u).Error
}

func (s *Store) DeleteUser(id string) error {
	return s.DB.Delete(&model.User{}, "id = ?", id).Error
}

func (s *Store) UpdateUserLastLogin(id string) error {
	now := time.Now()
	return s.DB.Model(&model.User{}).Where("id = ?", id).Update("last_login_at", &now).Error
}

// --- Credentials ---

func (s *Store) ListCredentials() ([]model.Credential, error) {
	var creds []model.Credential
	if err := s.DB.Order("created_at desc").Find(&creds).Error; err != nil {
		return nil, err
	}
	for i := range creds {
		creds[i].HasSecret = creds[i].SecretEnc != ""
	}
	return creds, nil
}

func (s *Store) GetCredential(id string) (*model.Credential, error) {
	var c model.Credential
	if err := s.DB.First(&c, "id = ?", id).Error; err != nil {
		return nil, err
	}
	c.HasSecret = c.SecretEnc != ""
	return &c, nil
}

func (s *Store) CreateCredential(c *model.Credential) error {
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	if c.AuthType == "" {
		c.AuthType = model.AuthTypePassword
	}
	c.HasSecret = c.SecretEnc != ""
	return s.DB.Create(c).Error
}

func (s *Store) UpdateCredential(c *model.Credential) error {
	c.HasSecret = c.SecretEnc != ""
	return s.DB.Save(c).Error
}

func (s *Store) DeleteCredential(id string) error {
	return s.DB.Delete(&model.Credential{}, "id = ?", id).Error
}

// --- SSH Gateways ---

func populateSSHGatewayHops(g *model.SSHGateway) {
	if g.HopsJSON == "" {
		return
	}
	hops, err := g.ParseHops()
	if err != nil {
		return
	}
	for i := range hops {
		hops[i].HasSecret = hops[i].SecretEnc != ""
	}
	g.Hops = hops
}

func (s *Store) ListSSHGateways() ([]model.SSHGateway, error) {
	var gws []model.SSHGateway
	if err := s.DB.Order("created_at desc").Find(&gws).Error; err != nil {
		return nil, err
	}
	for i := range gws {
		populateSSHGatewayHops(&gws[i])
	}
	return gws, nil
}

func (s *Store) GetSSHGateway(id string) (*model.SSHGateway, error) {
	var g model.SSHGateway
	if err := s.DB.First(&g, "id = ?", id).Error; err != nil {
		return nil, err
	}
	populateSSHGatewayHops(&g)
	return &g, nil
}

func (s *Store) CreateSSHGateway(g *model.SSHGateway) error {
	if g.ID == "" {
		g.ID = uuid.NewString()
	}
	if g.HopsJSON == "" && len(g.Hops) > 0 {
		if err := g.MarshalHops(g.Hops); err != nil {
			return err
		}
	}
	if g.HopsJSON == "" {
		g.HopsJSON = "[]"
	}
	return s.DB.Create(g).Error
}

func (s *Store) UpdateSSHGateway(g *model.SSHGateway) error {
	if g.HopsJSON == "" && len(g.Hops) > 0 {
		if err := g.MarshalHops(g.Hops); err != nil {
			return err
		}
	}
	if g.HopsJSON == "" {
		g.HopsJSON = "[]"
	}
	return s.DB.Save(g).Error
}

func (s *Store) DeleteSSHGateway(id string) error {
	return s.DB.Delete(&model.SSHGateway{}, "id = ?", id).Error
}

// --- Security Gateways ---

func (s *Store) ListSecurityGateways() ([]model.SecurityGateway, error) {
	var gws []model.SecurityGateway
	if err := s.DB.Order("created_at desc").Find(&gws).Error; err != nil {
		return nil, err
	}
	return gws, nil
}

func (s *Store) GetSecurityGateway(id string) (*model.SecurityGateway, error) {
	var g model.SecurityGateway
	if err := s.DB.First(&g, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *Store) GetSecurityGatewayByToken(token string) (*model.SecurityGateway, error) {
	var g model.SecurityGateway
	if err := s.DB.Where("token = ?", token).First(&g).Error; err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *Store) CreateSecurityGateway(g *model.SecurityGateway) error {
	if g.ID == "" {
		g.ID = uuid.NewString()
	}
	if g.Status == "" {
		g.Status = "offline"
	}
	return s.DB.Create(g).Error
}

func (s *Store) UpdateSecurityGateway(g *model.SecurityGateway) error {
	return s.DB.Save(g).Error
}

func (s *Store) DeleteSecurityGateway(id string) error {
	return s.DB.Delete(&model.SecurityGateway{}, "id = ?", id).Error
}

func (s *Store) UpdateSecurityGatewayStatus(id, status, remoteIP, hostname, osName, arch, version string) error {
	updates := map[string]any{
		"status": status,
	}
	if remoteIP != "" {
		updates["remote_ip"] = remoteIP
	}
	if hostname != "" {
		updates["hostname"] = hostname
	}
	if osName != "" {
		updates["os"] = osName
	}
	if arch != "" {
		updates["arch"] = arch
	}
	if version != "" {
		updates["agent_version"] = version
	}
	if status == "online" {
		now := time.Now()
		updates["last_heartbeat_at"] = &now
	}
	return s.DB.Model(&model.SecurityGateway{}).Where("id = ?", id).Updates(updates).Error
}

// --- Assets ---

func populateAssetDerived(a *model.Asset) {
	a.HasSecret = a.SecretEnc != ""
	a.ExtraConfig = a.ParseExtraConfig()
}

func (s *Store) ListAssets(protocol, keyword string) ([]model.Asset, error) {
	q := s.DB.Model(&model.Asset{})
	if protocol != "" {
		q = q.Where("protocol = ?", protocol)
	}
	if keyword != "" {
		like := "%" + strings.ToLower(keyword) + "%"
		q = q.Where(
			"LOWER(name) LIKE ? OR LOWER(host) LIKE ? OR LOWER(tags) LIKE ? OR LOWER(description) LIKE ?",
			like, like, like, like,
		)
	}
	var assets []model.Asset
	if err := q.Order("created_at desc").Find(&assets).Error; err != nil {
		return nil, err
	}
	for i := range assets {
		populateAssetDerived(&assets[i])
	}
	return assets, nil
}

func (s *Store) GetAsset(id string) (*model.Asset, error) {
	var a model.Asset
	if err := s.DB.First(&a, "id = ?", id).Error; err != nil {
		return nil, err
	}
	populateAssetDerived(&a)
	return &a, nil
}

func (s *Store) CreateAsset(a *model.Asset) error {
	if a.ID == "" {
		a.ID = uuid.NewString()
	}
	if a.GatewayType == "" {
		a.GatewayType = model.GatewayTypeDirect
	}
	if a.AuthType == "" {
		a.AuthType = model.AuthTypePassword
	}
	if a.ExtraConfigJSON == "" {
		a.MarshalExtraConfig(a.ExtraConfig)
	}
	a.HasSecret = a.SecretEnc != ""
	return s.DB.Create(a).Error
}

func (s *Store) UpdateAsset(a *model.Asset) error {
	if a.ExtraConfigJSON == "" {
		a.MarshalExtraConfig(a.ExtraConfig)
	}
	a.HasSecret = a.SecretEnc != ""
	return s.DB.Save(a).Error
}

func (s *Store) DeleteAsset(id string) error {
	return s.DB.Delete(&model.Asset{}, "id = ?", id).Error
}

// --- Sessions ---

func (s *Store) CreateSession(sess *model.Session) error {
	if sess.ID == "" {
		sess.ID = uuid.NewString()
	}
	if sess.StartedAt.IsZero() {
		sess.StartedAt = time.Now()
	}
	if sess.Status == "" {
		sess.Status = model.SessionStatusActive
	}
	sess.HasRecording = sess.RecordingPath != ""
	return s.DB.Create(sess).Error
}

func (s *Store) GetSession(id string) (*model.Session, error) {
	var sess model.Session
	if err := s.DB.First(&sess, "id = ?", id).Error; err != nil {
		return nil, err
	}
	sess.HasRecording = sess.RecordingPath != ""
	return &sess, nil
}

func (s *Store) UpdateSession(sess *model.Session) error {
	sess.HasRecording = sess.RecordingPath != ""
	return s.DB.Save(sess).Error
}

func (s *Store) FinishSession(id, status, errMsg string, bytesIn, bytesOut int64) error {
	sess, err := s.GetSession(id)
	if err != nil {
		return err
	}
	now := time.Now()
	dur := int64(now.Sub(sess.StartedAt).Seconds())
	if dur < 0 {
		dur = 0
	}
	updates := map[string]any{
		"status":        status,
		"ended_at":      &now,
		"duration_sec":  dur,
		"bytes_in":      bytesIn,
		"bytes_out":     bytesOut,
		"error_message": errMsg,
	}
	return s.DB.Model(&model.Session{}).Where("id = ?", id).Updates(updates).Error
}

func (s *Store) ListSessions(status, protocol, username string, limit int) ([]model.Session, error) {
	q := s.DB.Model(&model.Session{})
	if status != "" {
		q = q.Where("status = ?", status)
	}
	if protocol != "" {
		q = q.Where("protocol = ?", protocol)
	}
	if username != "" {
		q = q.Where("username = ?", username)
	}
	q = q.Order("started_at desc")
	if limit > 0 {
		q = q.Limit(limit)
	}
	var sessions []model.Session
	if err := q.Find(&sessions).Error; err != nil {
		return nil, err
	}
	for i := range sessions {
		sessions[i].HasRecording = sessions[i].RecordingPath != ""
	}
	return sessions, nil
}

// --- Audit Commands ---

func (s *Store) CreateAuditCommand(cmd *model.AuditCommand) error {
	if cmd.ID == "" {
		cmd.ID = uuid.NewString()
	}
	if cmd.ExecutedAt.IsZero() {
		cmd.ExecutedAt = time.Now()
	}
	return s.DB.Create(cmd).Error
}

func (s *Store) ListAuditCommands(sessionID, username, keyword string, limit int) ([]model.AuditCommand, error) {
	q := s.DB.Model(&model.AuditCommand{})
	if sessionID != "" {
		q = q.Where("session_id = ?", sessionID)
	}
	if username != "" {
		q = q.Where("username = ?", username)
	}
	if keyword != "" {
		like := "%" + strings.ToLower(keyword) + "%"
		q = q.Where("LOWER(command) LIKE ? OR LOWER(asset_name) LIKE ?", like, like)
	}
	q = q.Order("executed_at desc")
	if limit > 0 {
		q = q.Limit(limit)
	}
	var cmds []model.AuditCommand
	if err := q.Find(&cmds).Error; err != nil {
		return nil, err
	}
	return cmds, nil
}

// --- Login Logs ---

func (s *Store) CreateLoginLog(log *model.LoginLog) error {
	if log.ID == "" {
		log.ID = uuid.NewString()
	}
	if log.CreatedAt.IsZero() {
		log.CreatedAt = time.Now()
	}
	return s.DB.Create(log).Error
}

func (s *Store) ListLoginLogs(username string, limit int) ([]model.LoginLog, error) {
	q := s.DB.Model(&model.LoginLog{})
	if username != "" {
		q = q.Where("username = ?", username)
	}
	q = q.Order("created_at desc")
	if limit > 0 {
		q = q.Limit(limit)
	}
	var logs []model.LoginLog
	if err := q.Find(&logs).Error; err != nil {
		return nil, err
	}
	return logs, nil
}

// --- Dashboard ---

func (s *Store) GetDashboardStats() (*DashboardStats, error) {
	stats := &DashboardStats{}

	if err := s.DB.Model(&model.Asset{}).Count(&stats.TotalAssets).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.Asset{}).Where("protocol = ?", model.ProtocolSSH).Count(&stats.SSHAssets).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.Asset{}).Where("protocol = ?", model.ProtocolVNC).Count(&stats.VNCAssets).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.Asset{}).Where("protocol = ?", model.ProtocolRDP).Count(&stats.RDPAssets).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.SSHGateway{}).Count(&stats.SSHGateways).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.SecurityGateway{}).Count(&stats.SecurityGateways).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.SecurityGateway{}).Where("status = ?", "online").Count(&stats.OnlineSecurityGateways).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.Session{}).Where("status = ?", model.SessionStatusActive).Count(&stats.ActiveSessions).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.Session{}).Count(&stats.TotalSessions).Error; err != nil {
		return nil, err
	}
	if err := s.DB.Model(&model.AuditCommand{}).Count(&stats.TotalCommands).Error; err != nil {
		return nil, err
	}

	return stats, nil
}
