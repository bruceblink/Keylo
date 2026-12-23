package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Println("TLS_REJECTED")
		return
	}
	rootPEM, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Println("TLS_REJECTED")
		return
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		fmt.Println("TLS_REJECTED")
		return
	}
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	if os.Args[3] != "-" || os.Args[4] != "-" {
		identity, err := tls.LoadX509KeyPair(os.Args[3], os.Args[4])
		if err != nil {
			fmt.Println("TLS_REJECTED")
			return
		}
		config.Certificates = []tls.Certificate{identity}
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: config, Proxy: nil},
	}
	response, err := client.Get(os.Args[1])
	if err != nil {
		fmt.Println("TLS_REJECTED")
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusOK {
		fmt.Println("HTTP_200")
		return
	}
	fmt.Println("HTTP_REJECTED")
}
