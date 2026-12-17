package config

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
)

type Config struct {
	ListenAddr       string
	DataDir          string
	DBPath           string
	RecordDir        string
	AgentDir         string // directory containing prebuilt duoduo-agent-<os>-<arch> binaries
	AgentReleaseBase string // fallback GitHub Releases download base URL
	JWTSecret        string
	EncryptKey       string // 32-byte hex or arbitrary passphrase hashed to 32 bytes
	GuacdAddr        string // e.g. 127.0.0.1:4822
	AdminUser        string
	AdminPass        string
	PublicURL        string // optional public URL shown in agent install command
	GinMode          string
}

func Load() *Config {
	dataDir := getEnv("DUODUO_DATA_DIR", "./data")
	_ = os.MkdirAll(dataDir, 0o750)
	recordDir := getEnv("DUODUO_RECORD_DIR", filepath.Join(dataDir, "recordings"))
	_ = os.MkdirAll(recordDir, 0o750)

	jwtSecret := getEnv("DUODUO_JWT_SECRET", loadOrCreateSecret(filepath.Join(dataDir, ".jwt_secret")))
	encKey := getEnv("DUODUO_ENCRYPT_KEY", loadOrCreateSecret(filepath.Join(dataDir, ".encrypt_key")))

	return &Config{
		ListenAddr:       getEnv("DUODUO_LISTEN", ":8088"),
		DataDir:          dataDir,
		DBPath:           getEnv("DUODUO_DB_PATH", filepath.Join(dataDir, "duoduo.db")),
		RecordDir:        recordDir,
		AgentDir:         getEnv("DUODUO_AGENT_DIR", "./agents"),
		AgentReleaseBase: getEnv("DUODUO_AGENT_RELEASE_BASE", "https://github.com/li7hai26/duoduo-terminal/releases/latest/download"),
		JWTSecret:        jwtSecret,
		EncryptKey:       encKey,
		GuacdAddr:        getEnv("DUODUO_GUACD_ADDR", "127.0.0.1:4822"),
		AdminUser:        getEnv("DUODUO_ADMIN_USER", "admin"),
		AdminPass:        getEnv("DUODUO_ADMIN_PASS", "admin123"),
		PublicURL:        getEnv("DUODUO_PUBLIC_URL", ""),
		GinMode:          getEnv("GIN_MODE", "release"),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func GetEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func loadOrCreateSecret(path string) string {
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return string(b)
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	secret := hex.EncodeToString(buf)
	_ = os.WriteFile(path, []byte(secret), 0o600)
	return secret
}
