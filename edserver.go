package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
)

type encryptData struct {
	Plaintext string
}
type encryptResponse struct {
	Key        string
	Ciphertext string
	Nonce      string
}
type decryptData struct {
	Key        string
	Ciphertext string
	Nonce      string
}
type decryptResponse struct {
	Plaintext string
}

func encryptHandler(w http.ResponseWriter, req *http.Request) {
	var input encryptData
	decoder := json.NewDecoder(req.Body)
	decoder.Decode(&input)
	text := []byte(input.Plaintext)
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err.Error())
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err.Error())
	}
	nonce := make([]byte, aesgcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		panic(err.Error())
	}
	ciphertext := aesgcm.Seal(nil, nonce, text, nil)
	response := encryptResponse{
		Key:        fmt.Sprintf("%x", key),
		Nonce:      fmt.Sprintf("%x", nonce),
		Ciphertext: fmt.Sprintf("%x", ciphertext),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func decryptHandler(w http.ResponseWriter, req *http.Request) {
	var input decryptData
	decoder := json.NewDecoder(req.Body)
	decoder.Decode(&input)
	ctext := string(input.Ciphertext)
	ciphertext, _ := hex.DecodeString(ctext)
	ikey := string(input.Key)
	key, _ := hex.DecodeString(ikey)
	inonce := string(input.Nonce)
	nonce, _ := hex.DecodeString(inonce)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err.Error())
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err.Error())
	}
	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		panic(err.Error())
	}
	response := decryptResponse{
		Plaintext: fmt.Sprintf("%s", plaintext),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func withCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "index.html")
	})
	http.HandleFunc("/encrypt", withCORS(encryptHandler))
	http.HandleFunc("/decrypt", withCORS(decryptHandler))
	log.Fatal(http.ListenAndServe(":8090", nil))
}
