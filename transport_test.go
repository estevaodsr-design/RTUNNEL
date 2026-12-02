package transport

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeServer lê o pedido até a linha em branco, responde e escreve "after".
func fakeServer(t *testing.T, l net.Listener, reply, after string, gotReq chan<- string) {
	t.Helper()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var sb strings.Builder
		for {
			line, err := br.ReadString('\n')
			sb.WriteString(line)
			if err != nil || strings.TrimRight(line, "\r\n") == "" {
				break
			}
		}
		if gotReq != nil {
			gotReq <- sb.String()
		}
		io.WriteString(c, reply+after)
		time.Sleep(200 * time.Millisecond)
	}()
}

const ok101 = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"

func TestExpandPayload(t *testing.T) {
	got := string(ExpandPayload("GET / HTTP/1.1[lf]Host: [host][crlf][lf]", map[string]string{"host": "x.com"}))
	want := "GET / HTTP/1.1\nHost: x.com\r\n\n"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestDialPlainUpgradeAndBannerPreserved(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	req := make(chan string, 1)
	// banner chega junto do cabeçalho: não pode ser perdido.
	fakeServer(t, l, ok101, "SSH-2.0-OpenSSH_test\r\n", req)

	c, err := Dial(context.Background(), Config{
		DialAddr: l.Addr().String(),
		Payload:  "GET / HTTP/1.1[lf]Host: meu.exemplo[lf]Upgrade: websocket[lf][lf]",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "SSH-2.0-OpenSSH_test\r\n" {
		t.Fatalf("banner = %q err=%v", line, err)
	}
	if r := <-req; !strings.HasPrefix(r, "GET / HTTP/1.1\nHost: meu.exemplo\nUpgrade: websocket\n") {
		t.Fatalf("pedido enviado = %q", r)
	}
}

func TestDialRejectsNon101(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	fakeServer(t, l, "HTTP/1.1 403 Forbidden\r\n\r\n", "", nil)
	_, err := Dial(context.Background(), Config{DialAddr: l.Addr().String(), Payload: "GET / HTTP/1.1[lf][lf]"})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("esperava erro 403, veio %v", err)
	}
}

func TestDialRejectsGarbage(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	fakeServer(t, l, "SSH-2.0-x\r\n\r\n", "", nil)
	_, err := Dial(context.Background(), Config{DialAddr: l.Addr().String(), Payload: "x[lf][lf]"})
	if err == nil {
		t.Fatal("esperava erro de resposta inválida")
	}
}

func TestDialHeaderTimeout(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		time.Sleep(2 * time.Second)
		if c != nil {
			c.Close()
		}
	}()
	_, err := Dial(context.Background(), Config{
		DialAddr: l.Addr().String(), Payload: "x[lf][lf]", ReadTimeout: 300 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("esperava timeout")
	}
}

func TestDialTLSWithSNI(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "meu.exemplo"},
		DNSNames:  []string{"meu.exemplo"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(der)
	pool.AddCert(leaf)

	sniSeen := make(chan string, 1)
	l, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { sniSeen <- h.ServerName; return nil, nil },
	})
	defer l.Close()
	fakeServer(t, l, ok101, "SSH-2.0-tls\r\n", nil)

	// DialAddr é 127.0.0.1, mas o SNI e a validação usam "meu.exemplo".
	c, err := Dial(context.Background(), Config{
		DialAddr: l.Addr().String(), UseTLS: true, SNI: "meu.exemplo", RootCAs: pool,
		Payload: "GET / HTTP/1.1[lf]Host: meu.exemplo[lf]Upgrade: websocket[lf][lf]",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := <-sniSeen; got != "meu.exemplo" {
		t.Fatalf("SNI enviado = %q", got)
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	if line != "SSH-2.0-tls\r\n" {
		t.Fatalf("banner = %q", line)
	}
}

func TestDialTLSRejectsWrongCert(t *testing.T) {
	// Sem RootCAs, um certificado autoassinado deve ser recusado.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"meu.exemplo"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	l, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		if c != nil {
			c.Read(make([]byte, 1))
			c.Close()
		}
	}()
	_, err := Dial(context.Background(), Config{DialAddr: l.Addr().String(), UseTLS: true, SNI: "meu.exemplo"})
	if err == nil {
		t.Fatal("esperava falha de validação do certificado")
	}
}
