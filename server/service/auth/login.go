package auth

import (
	"net/http"
	"strings"
	"time"

	"NanoKVM-Server/authn"
	"NanoKVM-Server/config"
	"NanoKVM-Server/middleware"
	"NanoKVM-Server/proto"
	"NanoKVM-Server/utils"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

func (s *Service) Login(c *gin.Context) {
	var req proto.LoginReq
	var rsp proto.Response

	conf := config.GetInstance()
	if conf.Authentication == "disable" {
		rsp.OkRsp(c)
		return
	}

	clientIP := GetClientIP(c)
	settings, err := authn.CurrentSettings()
	if err != nil {
		rsp.ErrRsp(c, -3, "authentication unavailable")
		return
	}
	if !settings.LocalEnabled {
		c.JSON(http.StatusForbidden, gin.H{"code": -6, "msg": "password login is disabled"})
		return
	}
	if locked, code, msg := CheckLoginAttempt(clientIP); locked {
		time.Sleep(3 * time.Second)
		rsp.ErrRsp(c, code, msg)
		return
	}
	if err := proto.ParseFormRequest(c, &req); err != nil {
		time.Sleep(3 * time.Second)
		rsp.ErrRsp(c, -1, "invalid parameters")
		return
	}
	password, err := utils.DecodeDecrypt(req.Password)
	if err != nil || password == "" {
		s.loginFailed(c, clientIP, &rsp)
		return
	}
	user, ok, err := authn.DefaultStore.Authenticate(req.Username, password)
	if err != nil {
		log.Errorf("load account during login: %s", err)
		time.Sleep(2 * time.Second)
		rsp.ErrRsp(c, -3, "authentication unavailable")
		return
	}
	if !ok {
		s.loginFailed(c, clientIP, &rsp)
		return
	}

	ClearLoginAttempt(clientIP)
	token, err := middleware.GenerateSessionJWT(user.Username, user.TokenVersion, authn.MethodLocal, settings.Revision, "", time.Time{})
	if err != nil {
		time.Sleep(time.Second)
		rsp.ErrRsp(c, -3, "generate token failed")
		return
	}
	setSessionCookie(c, token, time.Time{}, false)
	rsp.OkRsp(c)
	log.Infof("user logged in: %s", user.Username)
}

func (s *Service) loginFailed(c *gin.Context, clientIP string, rsp *proto.Response) {
	time.Sleep(2 * time.Second)
	if locked, code, msg := RecordLoginFailure(clientIP); locked {
		rsp.ErrRsp(c, code, msg)
		return
	}
	rsp.ErrRsp(c, -2, "invalid username or password")
}

func (s *Service) Logout(c *gin.Context) {
	var rsp proto.Response
	principal, ok := middleware.CurrentPrincipal(c)
	conf := config.GetInstance()
	if ok && conf.Authentication != "disable" && conf.JWT.RevokeTokensOnLogout {
		if _, err := authn.DefaultStore.Revoke(principal.Username); err != nil {
			rsp.ErrRsp(c, -1, "failed to revoke session")
			return
		}
		middleware.RevokeUserSessions(principal.Username)
		log.Infof("user logged out: %s", principal.Username)
	}
	clearSessionCookie(c)
	rsp.OkRsp(c)
}

func (s *Service) GetAccount(c *gin.Context) {
	var rsp proto.Response
	localEnabled := true
	if config.GetInstance().Authentication != "disable" {
		settings, err := authn.CurrentSettings()
		if err != nil {
			rsp.ErrRsp(c, -1, "get account failed")
			return
		}
		localEnabled = settings.LocalEnabled
	}
	principal, ok := middleware.CurrentPrincipal(c)
	if !ok {
		rsp.ErrRsp(c, -1, "get account failed")
		return
	}
	rsp.OkRspWithData(c, &proto.GetAccountRsp{
		Username:     principal.Username,
		Role:         string(principal.Role),
		Permissions:  permissionStrings(principal.Permissions),
		AuthMethod:   principal.AuthMethod,
		LocalEnabled: localEnabled,
	})
}

func setSessionCookie(c *gin.Context, token string, expires time.Time, forceSecure bool) {
	conf := config.GetInstance()
	maxAge := int(conf.JWT.RefreshTokenDuration)
	if !expires.IsZero() {
		maxAge = min(maxAge, max(1, int(time.Until(expires).Seconds())))
	}
	secure := forceSecure || conf.Proto == "https" || c.Request.TLS != nil ||
		strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(
		middleware.CookieName,
		token,
		maxAge,
		"/",
		"",
		secure,
		true,
	)
}

func clearSessionCookie(c *gin.Context) {
	conf := config.GetInstance()
	secure := conf.Proto == "https" || c.Request.TLS != nil ||
		strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(middleware.CookieName, "", -1, "/", "", secure, true)
}
