package httphandler

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jlcs-es/go-knocking/config"
	"github.com/jlcs-es/go-knocking/whitelist"
)

type GoKnockingHandler struct {
	Configuration  *config.Configuration
	WhitelistVault *whitelist.WhitelistVault
}

func (this *GoKnockingHandler) GetHealth(c *gin.Context) {
	c.Status(http.StatusOK)
}

type GetStatusResponse struct {
	IPAddress        string `json:"ip_address"`
	Whitelisted      bool   `json:"whitelisted"`
	ExpiresAt        int64  `json:"expires_at"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
}

func (this *GoKnockingHandler) GetStatus(c *gin.Context) {
	// Only allow with api key
	_, err := this.getAPIKeyOrUnauthorized(c)
	if err != nil {
		log.Print(err.Error())
		return
	}

	ok, expirationTimestamp, err := this.WhitelistVault.VerifyIP(c.ClientIP())
	if err != nil {
		log.Printf("Error verifying client IP [%s]: %v", c.ClientIP(), err)
		c.Status(http.StatusInternalServerError)
		return
	}

	expiresInSeconds := time.Until(time.Unix(expirationTimestamp, 0))

	r := GetStatusResponse{
		IPAddress:        c.ClientIP(),
		Whitelisted:      ok,
		ExpiresAt:        expirationTimestamp,
		ExpiresInSeconds: int64(expiresInSeconds),
	}
	c.JSON(http.StatusOK, r)
}

func (this *GoKnockingHandler) GetVerify(c *gin.Context) {
	ok, _, _ := this.WhitelistVault.VerifyIP(c.ClientIP())
	if ok {
		c.Status(http.StatusOK)
	} else {
		c.Status(http.StatusForbidden) // 403 instead of 401 to avoid apps loging out
	}
}

type PostKnockBody struct {
	IPAddress string `json:"ip_address"`
	TTL       int    `json:"ttl"`
}

type PostKnockResponse struct {
	WhitelistedEntry string `json:"whitelisted_entry"`
	ExpiresAt        int64  `json:"expires_at"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
}

const MAX_KNOCK_BODY_BYTES = 4096
const MAX_TTL = 5184000

func (this *GoKnockingHandler) PostKnock(c *gin.Context) {
	clientIP := c.ClientIP()

	// Get API Key
	apiKeyConfiguration, err := this.getAPIKeyOrUnauthorized(c)
	if err != nil {
		log.Print(err.Error())
		return
	}

	// Wrap the body reader so only MaxUploadSize bytes are allowed
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MAX_KNOCK_BODY_BYTES)

	// Read the request body
	var body PostKnockBody
	if err := c.ShouldBind(&body); err != nil {
		log.Printf("Error reading knock body: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{"error": "error reading knock body"})
		return
	}

	// Get IP or CIDR to register
	ipOrCIDR := clientIP
	if len(body.IPAddress) != 0 {
		// Only with allowed api key
		if !apiKeyConfiguration.AllowRemoteWhitelist {
			log.Printf("API key lacks remote whitelist permission for client [%s] - apikeyName=[%s]: cidr=[%s]", clientIP, apiKeyConfiguration.Name, body.IPAddress)
			c.JSON(http.StatusUnauthorized, gin.H{"error": "API key lacks remote whitelist permission."})
			return
		}
		// Only if safe prefix
		if !isSafeCIDR(body.IPAddress) {
			log.Printf("Unsafe CIDR by client [%s] - apikeyName=[%s]: cidr=[%s]", clientIP, apiKeyConfiguration.Name, body.IPAddress)
			c.JSON(http.StatusBadRequest, gin.H{"error": "CIDR range too broad. Maximum 65536 addresses allowed."})
			return
		}
		ipOrCIDR = body.IPAddress
	}

	// Get TTL
	max_ttl := MAX_TTL
	if apiKeyConfiguration.MaxTTL != 0 {
		max_ttl = min(MAX_TTL, apiKeyConfiguration.MaxTTL)
	}
	ttl := max_ttl
	if body.TTL > 0 {
		ttl = min(ttl, body.TTL)
	}

	// Calculate expirationTimestamp
	expiresAt := time.Now().Add(time.Duration(ttl) * time.Second).Unix()

	// Insert whitelist entry
	err = this.WhitelistVault.InsertEntry(ipOrCIDR, expiresAt)
	if err != nil {
		log.Printf("Error inserting entry from [%s] - k: [%s] - v: [%d] - err: %v", clientIP, ipOrCIDR, expiresAt, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal error."})
		return
	}

	log.Printf("Successfully whitelisted [%s] for [%d] seconds. Requested by [%s] - apikeyName=[%s]", ipOrCIDR, ttl, clientIP, apiKeyConfiguration.Name)

	r := PostKnockResponse{
		WhitelistedEntry: ipOrCIDR,
		ExpiresAt:        expiresAt,
		ExpiresInSeconds: int64(ttl),
	}
	c.JSON(http.StatusOK, r)
}

type GetWhitelistResponse struct {
	Whitelisted map[string]int64 `json:"whitelisted"`
}

func (this *GoKnockingHandler) GetWhitelist(c *gin.Context) {
	// Only allow with special api key
	apiKeyConfiguration, err := this.getAPIKeyOrUnauthorized(c)
	if err != nil {
		log.Print(err.Error())
		return
	}
	if !apiKeyConfiguration.AllowAdminWhitelist {
		c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden."})
		return
	}

	whitelisted, err := this.WhitelistVault.GetAll()
	if err != nil {
		log.Panicf("failed to get whitelist: %v", err)
	}
	r := GetWhitelistResponse{
		Whitelisted: whitelisted,
	}
	c.JSON(http.StatusOK, r)
}

func isSafeCIDR(cidr string) bool {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() >= 16
	}
	if prefix.Addr().Is6() {
		return prefix.Bits() >= 64
	}
	return false
}

type apiKeyHeader struct {
	ApiKey string `header:"X-Api-Key" binding:"required"`
}

func (this *GoKnockingHandler) getAPIKeyOrUnauthorized(c *gin.Context) (*config.APIKeyConfiguration, error) {
	clientIP := c.ClientIP()

	// Get API Key from headers
	h := apiKeyHeader{}
	if err := c.ShouldBindHeader(&h); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or missing API key."})
		return nil, fmt.Errorf("Invalid or missing API key provided by [%s]", clientIP)
	}

	// Search the API Key entry in configuration
	apiKeyConfiguration := this.Configuration.GetAPIKeyConfiguration(h.ApiKey)
	if apiKeyConfiguration == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or missing API key."})
		return nil, fmt.Errorf("Invalid or missing API key provided by [%s]: apikey=[%s...]", clientIP, h.ApiKey[:5])
	}

	return apiKeyConfiguration, nil
}
