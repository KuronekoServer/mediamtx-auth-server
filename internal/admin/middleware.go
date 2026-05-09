package admin

import (
	"net/http"
	"time"

	"github.com/gorilla/sessions"
)

const (
	sessionKeyAdminID         = "admin_id"
	sessionKeyAdminUsername   = "admin_username"
	sessionKeyAuthenticatedAt = "admin_authenticated_at"
	sessionKeyCSRFToken       = "csrf_token"
	sessionKeyFlashSuccess    = "flash_success"
	sessionKeyFlashError      = "flash_error"
	sessionKeyOTPSetup        = "otp_setup"
)

// sessionStore はgorilla/sessionsのCookieStoreです。
// main.goで初期化後にここに渡します。
var sessionStore sessions.Store

// SetSessionStore はセッションストアを設定します（起動時に1回呼ぶ）。
func SetSessionStore(store sessions.Store) {
	sessionStore = store
}

// getSession はセッションを取得します。
func getSession(r *http.Request, sessionName string) *sessions.Session {
	sess, _ := sessionStore.Get(r, sessionName)
	return sess
}

// getFlashMessages はフラッシュメッセージを取得してセッションからクリアします。
func getFlashMessages(sess *sessions.Session) (success []string, errors []string) {
	if v, ok := sess.Values[sessionKeyFlashSuccess]; ok {
		if msgs, ok := v.([]string); ok {
			success = msgs
		}
	}
	if v, ok := sess.Values[sessionKeyFlashError]; ok {
		if msgs, ok := v.([]string); ok {
			errors = msgs
		}
	}
	delete(sess.Values, sessionKeyFlashSuccess)
	delete(sess.Values, sessionKeyFlashError)
	return
}

// setFlash はフラッシュメッセージをセッションに設定します。
func setFlash(sess *sessions.Session, key string, msgs []string) {
	sess.Values[key] = msgs
}

// getCSRFToken はセッションからCSRFトークンを取得または生成します。
func getCSRFToken(sess *sessions.Session) string {
	if v, ok := sess.Values[sessionKeyCSRFToken]; ok {
		if token, ok := v.(string); ok && token != "" {
			return token
		}
	}
	return ""
}

// setCSRFToken はCSRFトークンをセッションに保存します。
func setCSRFToken(sess *sessions.Session, token string) {
	sess.Values[sessionKeyCSRFToken] = token
}

// validateCSRF はフォームから送信されたCSRFトークンを検証します。
func validateCSRF(sess *sessions.Session, submitted string) bool {
	if submitted == "" {
		return false
	}
	stored := getCSRFToken(sess)
	if stored == "" {
		return false
	}
	// 定数時間比較
	return secureEqual(stored, submitted)
}

// secureEqual は定数時間で文字列を比較します（タイミング攻撃対策）。
func secureEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// getOTPSetup はセッションからOTPセットアップ情報を取得します。
func getOTPSetup(sess *sessions.Session, adminID int64) (secret string, ok bool) {
	v, exists := sess.Values[sessionKeyOTPSetup]
	if !exists {
		return "", false
	}
	setupMap, isMap := v.(map[int64]otpSetupEntry)
	if !isMap {
		return "", false
	}
	entry, exists := setupMap[adminID]
	if !exists {
		return "", false
	}
	// 10分以内か確認
	if time.Since(entry.CreatedAt) > 10*time.Minute {
		return "", false
	}
	return entry.Secret, true
}

type otpSetupEntry struct {
	Secret    string
	CreatedAt time.Time
}

// setOTPSetup はOTPセットアップ情報をセッションに保存します。
func setOTPSetup(sess *sessions.Session, adminID int64, secret string) {
	v := sess.Values[sessionKeyOTPSetup]
	setupMap, isMap := v.(map[int64]otpSetupEntry)
	if !isMap {
		setupMap = make(map[int64]otpSetupEntry)
	}
	// 期限切れエントリを削除
	for k, entry := range setupMap {
		if time.Since(entry.CreatedAt) > 10*time.Minute {
			delete(setupMap, k)
		}
	}
	setupMap[adminID] = otpSetupEntry{Secret: secret, CreatedAt: time.Now()}
	sess.Values[sessionKeyOTPSetup] = setupMap
}

// clearOTPSetup はOTPセットアップ情報をセッションから削除します。
func clearOTPSetup(sess *sessions.Session, adminID int64) {
	v := sess.Values[sessionKeyOTPSetup]
	if setupMap, isMap := v.(map[int64]otpSetupEntry); isMap {
		delete(setupMap, adminID)
		sess.Values[sessionKeyOTPSetup] = setupMap
	}
}
