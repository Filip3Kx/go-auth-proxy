package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen       string   `yaml:"listen"`
	Upstream     string   `yaml:"upstream"`
	APIKeyHeader string   `yaml:"api_key_header"`
	Rules        []Rule   `yaml:"rules"`
	PublicPaths  []string `yaml:"public_paths"`
}

type Rule struct {
	Path string   `yaml:"path"`
	Keys []string `yaml:"keys"`
}

type AuthProxy struct {
	config       *Config
	reverseProxy *httputil.ReverseProxy
	keyMap       map[string][][32]byte // path pattern -> list of valid hashed keys
}

func main() {
	configPath := flag.String("config", "config.yaml", "Path to config file")
	flag.Parse()

	config, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Override with env vars if set
	if upstream := os.Getenv("UPSTREAM_URL"); upstream != "" {
		config.Upstream = upstream
	}
	if listen := os.Getenv("LISTEN_ADDR"); listen != "" {
		config.Listen = listen
	}
	if header := os.Getenv("API_KEY_HEADER"); header != "" {
		config.APIKeyHeader = header
	}

	proxy, err := NewAuthProxy(config)
	if err != nil {
		log.Fatalf("Failed to create proxy: %v", err)
	}

	log.Printf("Auth proxy starting on %s", config.Listen)
	log.Printf("Forwarding to upstream: %s", config.Upstream)
	log.Printf("API key header: %s", config.APIKeyHeader)
	log.Printf("Loaded %d rules, %d public paths", len(config.Rules), len(config.PublicPaths))

	if err := http.ListenAndServe(config.Listen, proxy); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, err
	}

	seenPaths := make(map[string]bool)
	for i := range config.Rules {
		rule := &config.Rules[i]
		if seenPaths[rule.Path] {
			return nil, fmt.Errorf("duplicate path in rules: %s", rule.Path)
		}
		seenPaths[rule.Path] = true

		for j, key := range rule.Keys {
			expanded := os.ExpandEnv(key)
			if expanded == "" {
				return nil, fmt.Errorf("empty API key for path %s after expansion", rule.Path)
			}
			rule.Keys[j] = expanded
		}
	}

	if config.Listen == "" {
		config.Listen = ":8080"
	}
	if config.APIKeyHeader == "" {
		config.APIKeyHeader = "X-API-Key"
	}

	return &config, nil
}

func NewAuthProxy(config *Config) (*AuthProxy, error) {
	upstreamURL, err := url.Parse(config.Upstream)
	if err != nil {
		return nil, err
	}

	// Build key map for fast lookup
	// We store hashed keys to allow constant-time comparison and mitigate timing leaks
	keyMap := make(map[string][][32]byte)
	for _, rule := range config.Rules {
		keys := make([][32]byte, 0, len(rule.Keys))
		for _, key := range rule.Keys {
			// Normalize keys
			normalized := strings.TrimSpace(strings.TrimPrefix(key, "Bearer "))
			hash := sha256.Sum256([]byte(normalized))
			keys = append(keys, hash)
		}
		keyMap[rule.Path] = keys
	}

	proxy := &AuthProxy{
		config:       config,
		reverseProxy: httputil.NewSingleHostReverseProxy(upstreamURL),
		keyMap:       keyMap,
	}

	proxy.reverseProxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("Proxy error: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{
			"error": "upstream unavailable",
		})
	}

	return proxy, nil
}

func (p *AuthProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Limit request body size to 10MB to prevent DoS
	r.Body = http.MaxBytesReader(w, r.Body, 10*1024*1024)

	originalPath := r.URL.Path
	cleanedPath := path.Clean(originalPath)

	if !path.IsAbs(cleanedPath) {
		cleanedPath = "/" + cleanedPath
	}

	r.URL.Path = cleanedPath
	r.URL.RawPath = ""

	if p.isPublicPath(cleanedPath) {
		p.reverseProxy.ServeHTTP(w, r)
		return
	}

	rule := p.findMatchingRule(cleanedPath)
	if rule == nil {
		// No rule found - deny by default
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "no access rule for this path",
		})
		return
	}

	authHeader := r.Header.Get(p.config.APIKeyHeader)
	if authHeader == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "missing API key",
		})
		return
	}

	providedToken := authHeader
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		providedToken = strings.TrimSpace(authHeader[7:])
	}

	providedHash := sha256.Sum256([]byte(providedToken))

	validKeys := p.keyMap[rule.Path]
	authorized := false
	for _, validKey := range validKeys {
		if subtle.ConstantTimeCompare(validKey[:], providedHash[:]) == 1 {
			authorized = true
			break
		}
	}

	if !authorized {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "invalid API key",
		})
		return
	}

	// Key is valid - forward request
	log.Printf("Authenticated request: %s %s (was: %s)", r.Method, cleanedPath, originalPath)
	p.reverseProxy.ServeHTTP(w, r)
}

func (p *AuthProxy) isPublicPath(path string) bool {
	for _, publicPath := range p.config.PublicPaths {
		if matchPath(publicPath, path) {
			return true
		}
	}
	return false
}

func (p *AuthProxy) findMatchingRule(path string) *Rule {
	// Try exact match first
	for i := range p.config.Rules {
		if p.config.Rules[i].Path == path {
			return &p.config.Rules[i]
		}
	}

	// Try pattern match
	for i := range p.config.Rules {
		if matchPath(p.config.Rules[i].Path, path) {
			return &p.config.Rules[i]
		}
	}

	return nil
}

// matchPath matches a pattern against a path
// Supports:
//   - *  matches a single path segment
//   - ** matches everything (must be at end)
func matchPath(pattern, path string) bool {
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return path == prefix || strings.HasPrefix(path, prefix+"/")
	}

	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")

	if len(patternParts) != len(pathParts) {
		return false
	}

	for i, pp := range patternParts {
		if pp == "*" {
			continue
		}
		if pp != pathParts[i] {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}
