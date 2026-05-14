package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestPathTraversalBypass(t *testing.T) {
	// Setup a mock upstream server
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"path": r.URL.Path})
	}))
	defer upstream.Close()

	// Configure the proxy
	config := &Config{
		Upstream:     upstream.URL,
		APIKeyHeader: "Authorization",
		Rules: []Rule{
			{
				Path: "/client1/**",
				Keys: []string{"client1-key"},
			},
		},
	}

	proxy, err := NewAuthProxy(config)
	if err != nil {
		t.Fatalf("Failed to create proxy: %v", err)
	}

	tests := []struct {
		name           string
		path           string
		key            string
		expectedStatus int
	}{
		{
			name:           "Valid access",
			path:           "/client1/resource",
			key:            "Bearer client1-key",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Traversal bypass attempt",
			path:           "/client1/../client2/secret",
			key:            "Bearer client1-key",
			expectedStatus: http.StatusForbidden, // Should resolve to /client2/secret which is NOT in rules
		},
		{
			name:           "Normalization check",
			path:           "//client1/resource",
			key:            "Bearer client1-key",
			expectedStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.path, nil)
			req.Header.Set("Authorization", tt.key)
			w := httptest.NewRecorder()

			proxy.ServeHTTP(w, req)

			if w.Code != tt.expectedStatus {
				t.Errorf("expected status %d, got %d. Body: %s", tt.expectedStatus, w.Code, w.Body.String())
			}
		})
	}
}

func TestBearerTokenParsing(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	config := &Config{
		Upstream:     upstream.URL,
		APIKeyHeader: "Authorization",
		Rules: []Rule{
			{
				Path: "/test",
				Keys: []string{"Bearer my-secret-token"},
			},
		},
	}

	proxy, err := NewAuthProxy(config)
	if err != nil {
		t.Fatalf("Failed to create proxy: %v", err)
	}

	tests := []struct {
		name           string
		headerValue    string
		expectedStatus int
	}{
		{
			name:           "Exact match with Bearer prefix",
			headerValue:    "Bearer my-secret-token",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Lowercase bearer prefix",
			headerValue:    "bearer my-secret-token",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Token only (no prefix)",
			headerValue:    "my-secret-token",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Token with extra spaces",
			headerValue:    "Bearer   my-secret-token  ",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "Invalid token",
			headerValue:    "Bearer wrong-token",
			expectedStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/test", nil)
			req.Header.Set("Authorization", tt.headerValue)
			w := httptest.NewRecorder()

			proxy.ServeHTTP(w, req)

			if w.Code != tt.expectedStatus {
				t.Errorf("%s: expected status %d, got %d", tt.name, tt.expectedStatus, w.Code)
			}
		})
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name        string
		yamlContent string
		envVars     map[string]string
		wantErr     bool
	}{
		{
			name: "Valid config",
			yamlContent: `
upstream: http://localhost:8081
rules:
  - path: /api
    keys: ["key1"]
`,
			wantErr: false,
		},
		{
			name: "Duplicate path",
			yamlContent: `
upstream: http://localhost:8081
rules:
  - path: /api
    keys: ["key1"]
  - path: /api
    keys: ["key2"]
`,
			wantErr: true,
		},
		{
			name: "Empty key",
			yamlContent: `
upstream: http://localhost:8081
rules:
  - path: /api
    keys: [""]
`,
			wantErr: true,
		},
		{
			name: "Empty key after expansion",
			yamlContent: `
upstream: http://localhost:8081
rules:
  - path: /api
    keys: ["${MISSING_VAR}"]
`,
			wantErr: true,
		},
		{
			name: "Valid key after expansion",
			yamlContent: `
upstream: http://localhost:8081
rules:
  - path: /api
    keys: ["${EXISTING_VAR}"]
`,
			envVars: map[string]string{"EXISTING_VAR": "secret"},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set env vars
			for k, v := range tt.envVars {
				t.Setenv(k, v)
			}

			// Create temp file
			tmpfile, err := os.CreateTemp("", "config-*.yaml")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(tmpfile.Name())

			if _, err := tmpfile.Write([]byte(tt.yamlContent)); err != nil {
				t.Fatal(err)
			}
			if err := tmpfile.Close(); err != nil {
				t.Fatal(err)
			}

			_, err = loadConfig(tmpfile.Name())
			if (err != nil) != tt.wantErr {
				t.Errorf("loadConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestPathNormalization(t *testing.T) {
	var receivedPath string
	var receivedRawPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedRawPath = r.URL.RawPath
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	config := &Config{
		Upstream:     upstream.URL,
		APIKeyHeader: "X-API-Key",
		Rules: []Rule{
			{
				Path: "/api/v1/resource",
				Keys: []string{"valid-key"},
			},
		},
	}

	proxy, err := NewAuthProxy(config)
	if err != nil {
		t.Fatalf("Failed to create proxy: %v", err)
	}

	tests := []struct {
		name         string
		requestPath  string
		expectedPath string
	}{
		{
			name:         "Encoded characters",
			requestPath:  "/api/v1/%72esource", // %72 is 'r'
			expectedPath: "/api/v1/resource",
		},
		{
			name:         "Path traversal in URL",
			requestPath:  "/api/v1/../v1/resource",
			expectedPath: "/api/v1/resource",
		},
		{
			name:         "Multiple slashes",
			requestPath:  "/api//v1///resource",
			expectedPath: "/api/v1/resource",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			receivedPath = ""
			req := httptest.NewRequest("GET", tt.requestPath, nil)
			req.Header.Set("X-API-Key", "valid-key")
			w := httptest.NewRecorder()

			proxy.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("expected status 200, got %d. Body: %s", w.Code, w.Body.String())
			}
			if receivedPath != tt.expectedPath {
				t.Errorf("expected upstream path %q, got %q", tt.expectedPath, receivedPath)
			}
			if receivedRawPath != "" {
				t.Errorf("expected upstream RawPath to be empty, got %q", receivedRawPath)
			}
		})
	}
}
