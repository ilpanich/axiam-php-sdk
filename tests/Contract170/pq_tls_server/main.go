// Test-only TLS 1.3 server for tests/Contract170/PostQuantumKexTest.php (CONTRACT.md §6.2).
//
// It accepts exactly one key-exchange group — X25519MLKEM768 (-group hybrid), X25519
// (-group x25519), SecP256r1MLKEM768 (-group p256mlkem768), SecP384r1MLKEM1024
// (-group p384mlkem1024; both need Go 1.26) or P-521 (-group p521) — so a handshake that completes proves which group was negotiated. Every
// handshake's outcome is written to stdout as one line, which is the test's oracle for
// transports whose own client cannot report the group (cURL, PHP streams, ext-grpc):
//
//	LISTEN <port>
//	GROUPS <ids>     (with -hello: the client's supported_groups, in its order)
//	HANDSHAKE OK <group>
//	HANDSHAKE FAIL
//
// After a successful handshake it answers one HTTP/1.1 request with `200 {}` and closes; any
// other protocol (AMQP, HTTP/2) simply sees the connection close. Requires Go 1.24 or later
// (tls.X25519MLKEM768).
//
// -tls 1.2 caps the server at TLS 1.2 (with -group x25519 only: the hybrid group is TLS 1.3's),
// for tests/Contract173/TlsMinimumTest.php (CONTRACT.md §6.3): a client that enforces the
// TLS 1.3 floor makes every handshake against it a HANDSHAKE FAIL.
//
// The server's certificate is generated at start-up: a self-signed ECDSA P-256 certificate for
// 127.0.0.1 and localhost, whose key exists only in this process's memory. Only the
// certificate (public) is written, to -ca-out, for the client to trust through customCa.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// selfSigned makes the throwaway server identity and writes its certificate to caOut.
func selfSigned(caOut string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "axiam-sdk-test-only-pq-server"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(caOut, certPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func main() {
	group := flag.String("group", "", "hybrid | x25519 | p256mlkem768 | p384mlkem1024 | p521")
	hello := flag.Bool("hello", false, "also log each ClientHello's supported_groups")
	caOut := flag.String("ca-out", "", "where to write the server certificate (PEM) the client trusts")
	version := flag.String("tls", "1.3", "1.3 | 1.2 (1.2 caps the server at TLS 1.2)")
	flag.Parse()

	var curve tls.CurveID
	var name string
	switch *group {
	case "hybrid":
		curve, name = tls.X25519MLKEM768, "X25519MLKEM768"
	case "x25519":
		curve, name = tls.X25519, "x25519"
	case "p256mlkem768": // by codepoint, so that an older Go still builds the server
		curve, name = tls.CurveID(0x11EB), "SecP256r1MLKEM768"
	case "p384mlkem1024":
		curve, name = tls.CurveID(0x11ED), "SecP384r1MLKEM1024"
	case "p521":
		curve, name = tls.CurveP521, "secp521r1"
	default:
		fmt.Fprintln(os.Stderr, "-group is not one of the supported names")
		os.Exit(2)
	}

	minVersion, maxVersion := uint16(tls.VersionTLS13), uint16(tls.VersionTLS13)
	switch *version {
	case "1.3":
	case "1.2":
		if *group != "x25519" {
			fmt.Fprintln(os.Stderr, "-tls 1.2 needs -group x25519")
			os.Exit(2)
		}
		minVersion, maxVersion = tls.VersionTLS12, tls.VersionTLS12
	default:
		fmt.Fprintln(os.Stderr, "-tls must be 1.3 or 1.2")
		os.Exit(2)
	}

	cert, err := selfSigned(*caOut)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	config := &tls.Config{
		MinVersion:       minVersion,
		MaxVersion:       maxVersion,
		CurvePreferences: []tls.CurveID{curve},
		Certificates:     []tls.Certificate{cert},
		NextProtos:       []string{"h2", "http/1.1", "amqp"},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var out sync.Mutex
	say := func(line string) {
		out.Lock()
		defer out.Unlock()
		fmt.Println(line)
		os.Stdout.Sync()
	}
	if *hello {
		config.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			ids := make([]string, len(info.SupportedCurves))
			for i, id := range info.SupportedCurves {
				ids[i] = fmt.Sprintf("%d", uint16(id))
			}
			say("GROUPS " + strings.Join(ids, " "))
			return nil, nil
		}
	}
	say(fmt.Sprintf("LISTEN %d", ln.Addr().(*net.TCPAddr).Port))

	for {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		go func(raw net.Conn) {
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
			conn := tls.Server(raw, config)
			if err := conn.Handshake(); err != nil {
				say("HANDSHAKE FAIL")
				return
			}
			say("HANDSHAKE OK " + name)
			if conn.ConnectionState().NegotiatedProtocol != "http/1.1" && conn.ConnectionState().NegotiatedProtocol != "" {
				return
			}
			reader := bufio.NewReader(conn)
			if head, err := reader.Peek(4); err != nil || string(head) == "AMQP" {
				return // an AMQP client: the handshake was all the test needed
			}
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(line, "\r\n") == "" {
					break
				}
			}
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"))
		}(raw)
	}
}
