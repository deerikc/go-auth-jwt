package main

import (
	"errors"
	"net/http"
)

var ErrFoo = errors.New("Unauthorized")

func Authorize(r *http.Request) error {
	username := r.FormValue("username")
	user, ok := users[username]
	if !ok {
		return ErrFoo
	}
	
	st, err := r.Cookie("session_token")
	if err != nil || st.Value != user.SessionToken || st.Value == "" {
		return ErrFoo
	}

	csrf := r.Header.Get("X-CSRF-Token")
	if csrf != user.CSRFToken || csrf == "" {
		return ErrFoo
	}

	return nil
}