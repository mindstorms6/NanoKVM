package auth

import (
	"net/http"
	"reflect"
	"time"

	"NanoKVM-Server/authn"
	"NanoKVM-Server/config"
	"NanoKVM-Server/middleware"
	"NanoKVM-Server/proto"

	"github.com/gin-gonic/gin"
)

func (s *Service) LoginMethods(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var rsp proto.Response
	if config.GetInstance().Authentication == "disable" {
		rsp.OkRspWithData(c, gin.H{"localEnabled": false, "oidcEnabled": false, "oidcDisplayName": "", "authenticationDisabled": true})
		return
	}
	settings, err := authn.CurrentSettings()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"code": -1, "msg": "authentication unavailable"})
		return
	}
	rsp.OkRspWithData(c, gin.H{
		"localEnabled":           settings.LocalEnabled,
		"oidcEnabled":            settings.OIDC.Enabled,
		"oidcDisplayName":        settings.OIDC.DisplayName,
		"authenticationDisabled": false,
	})
}

func redactedSettings(settings authn.Settings) gin.H {
	configured := settings.OIDC.ClientSecret != ""
	settings.OIDC.ClientSecret = ""
	return gin.H{"settings": settings, "clientSecretConfigured": configured}
}

func (s *Service) GetSettings(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if config.GetInstance().Authentication == "disable" {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	var rsp proto.Response
	settings, err := authn.CurrentSettings()
	if err != nil {
		rsp.ErrRsp(c, -1, "failed to load authentication settings")
		return
	}
	rsp.OkRspWithData(c, redactedSettings(settings))
}

func (s *Service) SetSettings(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var rsp proto.Response
	if err := http.NewCrossOriginProtection().Check(c.Request); err != nil {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	if config.GetInstance().Authentication == "disable" {
		rsp.ErrRsp(c, -1, "enable authentication in server.yaml before configuring login methods")
		return
	}
	var req struct {
		authn.Settings
		ClearClientSecret bool `json:"clearClientSecret"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if err := c.ShouldBindJSON(&req); err != nil {
		rsp.ErrRsp(c, -1, "invalid authentication settings")
		return
	}
	previous, err := authn.CurrentSettings()
	if err != nil {
		rsp.ErrRsp(c, -1, "failed to load authentication settings")
		return
	}
	next := req.Settings
	if err = next.PrepareUpdate(previous, req.ClearClientSecret); err != nil {
		rsp.ErrRsp(c, -1, err.Error())
		return
	}
	principal, ok := middleware.CurrentPrincipal(c)
	oldToken := middleware.CurrentToken(c)
	if !ok || oldToken == nil || oldToken.ExpiresAt == nil || oldToken.AuthRevision != previous.Revision {
		rsp.ErrRsp(c, -1, "invalid session")
		return
	}
	for i := range next.OIDC.Bindings {
		binding := &next.OIDC.Bindings[i]
		// IDs are server-owned. A round trip must preserve an existing link,
		// including a stale one, rather than silently attaching a reused name.
		binding.AccountID = ""
		for _, old := range previous.OIDC.Bindings {
			if old.Subject == binding.Subject && old.Username == binding.Username {
				binding.AccountID = old.AccountID
				break
			}
		}
		if binding.AccountID == "" {
			user, getErr := authn.DefaultStore.Get(binding.Username)
			if getErr != nil {
				rsp.ErrRsp(c, -1, "OIDC bindings must name existing local accounts")
				return
			}
			binding.AccountID = user.ID
		}
	}
	user, err := authn.DefaultStore.Get(principal.Username)
	if err != nil {
		rsp.ErrRsp(c, -1, "invalid session")
		return
	}
	// Prove the replacement login works before turning off the fallback. Do not
	// change the provider and remove the fallback in the same save.
	sameOIDC := reflect.DeepEqual(previous.OIDC, next.OIDC)
	if !next.LocalEnabled && (principal.AuthMethod != authn.MethodOIDC || !sameOIDC ||
		!next.AllowsSession(authn.MethodOIDC, next.Revision, principal.OIDCSubject, principal.Username, user.ID)) {
		rsp.ErrRsp(c, -1, "save OIDC settings and sign in as an OIDC administrator before disabling password login")
		return
	}
	if next.OIDC.Enabled {
		if _, err = s.discoverProvider(next); err != nil {
			rsp.ErrRsp(c, -1, "OIDC discovery failed; check issuer, TLS trust and connectivity")
			return
		}
	}
	if !time.Now().Before(oldToken.ExpiresAt.Time) || c.Request.Context().Err() != nil {
		rsp.ErrRsp(c, -1, "session expired")
		return
	}
	saved, err := authn.DefaultStore.SaveSettingsAsAdmin(principal.Username, oldToken.TokenVersion, next, req.ClearClientSecret)
	if err != nil {
		rsp.ErrRsp(c, -1, err.Error())
		return
	}
	// The new revision invalidates every previous session and pending flow.
	if users, listErr := authn.DefaultStore.List(); listErr == nil {
		for _, user := range users {
			middleware.RevokeUserSessions(user.Username)
		}
	}
	method := principal.AuthMethod
	if method == "" {
		method = authn.MethodLocal
	}
	// Keep the original token version and deadline. A concurrent revocation
	// must invalidate the replacement as well.
	if saved.AllowsSession(method, saved.Revision, principal.OIDCSubject, principal.Username, user.ID) && (method != authn.MethodOIDC || sameOIDC) {
		expires := oldToken.ExpiresAt.Time
		token, tokenErr := middleware.GenerateSessionJWT(user.Username, oldToken.TokenVersion, method, saved.Revision, principal.OIDCSubject, expires)
		if tokenErr == nil {
			setSessionCookie(c, token, expires, method == authn.MethodOIDC && secureOIDCCookie(saved))
		} else {
			clearSessionCookie(c)
		}
	} else {
		clearSessionCookie(c)
	}
	rsp.OkRspWithData(c, redactedSettings(saved))
}
