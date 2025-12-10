package main

import (
	"fmt"
	"net/http"
)

type Login struct {
	Username       string `json:"username"`
	Password       string `json:"password"`
	HashedPassword string `json:"hashed_password"`
	SessionToken   string `json:"session_token"`
	CSRFToken      string `json:"csrf_token"`
}

var users = map[string]Login{}

func main() {
	fmt.Println("Hello World")
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/register", registerHandler)
	http.HandleFunc("/protected", protectedHandler)
	http.HandleFunc("/logout", logoutHandler)
	http.ListenAndServe(":8080", nil)
}


