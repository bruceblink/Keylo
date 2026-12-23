package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSessionManagerPersistsProfile(t *testing.T) {
	want := profile{
		Subject:       "subject-123",
		Name:          "Example User",
		Email:         "user@example.test",
		EmailVerified: true,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/store", func(w http.ResponseWriter, r *http.Request) {
		sessions.Put(r.Context(), "user", want)
	})
	mux.HandleFunc("/read", func(w http.ResponseWriter, r *http.Request) {
		user, ok := sessions.Get(r.Context(), "user").(profile)
		if !ok {
			http.Error(w, "profile was not restored", http.StatusInternalServerError)
			return
		}
		if err := json.NewEncoder(w).Encode(user); err != nil {
			t.Errorf("encode restored profile: %v", err)
		}
	})
	handler := sessions.LoadAndSave(mux)

	storeResponse := httptest.NewRecorder()
	handler.ServeHTTP(storeResponse, httptest.NewRequest(http.MethodGet, "/store", nil))
	if storeResponse.Code != http.StatusOK {
		t.Fatalf("store response status = %d, want %d", storeResponse.Code, http.StatusOK)
	}
	cookies := storeResponse.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("store response did not set a session cookie")
	}

	readRequest := httptest.NewRequest(http.MethodGet, "/read", nil)
	readRequest.AddCookie(cookies[0])
	readResponse := httptest.NewRecorder()
	handler.ServeHTTP(readResponse, readRequest)
	if readResponse.Code != http.StatusOK {
		t.Fatalf("read response status = %d, want %d", readResponse.Code, http.StatusOK)
	}

	var got profile
	if err := json.NewDecoder(readResponse.Body).Decode(&got); err != nil {
		t.Fatalf("decode restored profile: %v", err)
	}
	if got != want {
		t.Fatalf("restored profile = %#v, want %#v", got, want)
	}
}
