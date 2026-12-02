// Package transport abre o canal de bytes sobre o qual o SSH roda.
//
// Fluxo suportado (protocolos abertos):
//
//	TCP -> [TLS com SNI opcional] -> [pedido HTTP opcional] -> espera "101" -> fluxo cru
//
// Depois do 101 o net.Conn devolvido é um fluxo TCP comum, pronto para o
// cliente SSH. Este pacote não conhece SSH nem UI.
package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const maxHeaderBytes = 16 * 1024

// Config descreve como abrir o canal.
type Config struct {
	// DialAddr é "host:porta" onde o TCP é aberto (IP do proxy ou do servidor).
	DialAddr string
	// UseTLS liga TLS depois do TCP.
	UseTLS bool
	// SNI é o ServerName enviado no handshake TLS.
	SNI string
	// MinTLSVersion, por exemplo tls.VersionTLS12. Zero usa TLS 1.2.
	MinTLSVersion uint16
	// RootCAs permite fixar as CAs (usado em testes). Nil usa as do sistema.
	RootCAs *x509.CertPool
	// Payload é o pedido enviado depois do TLS. Vazio = não envia nada.
	// Aceita [lf], [crlf], [cr], [host], [port].
	Payload string
	// ExpectStatus é o código esperado na resposta. Zero = 101.
	ExpectStatus int
	// ConnectTimeout cobre TCP + TLS. Zero = 15s.
	ConnectTimeout time.Duration
	// ReadTimeout cobre a leitura do cabeçalho de resposta. Zero = 30s.
	ReadTimeout time.Duration
}

// ExpandPayload troca os marcadores do painel pelos bytes reais.
func ExpandPayload(tpl string, vars map[string]string) []byte {
	pairs := []string{"[crlf]", "\r\n", "[lf]", "\n", "[cr]", "\r"}
	for k, v := range vars {
		pairs = append(pairs, "["+k+"]", v)
	}
	return []byte(strings.NewReplacer(pairs...).Replace(tpl))
}

// Dial abre o canal conforme cfg e devolve o fluxo já posicionado após o cabeçalho.
func Dial(ctx context.Context, cfg Config) (net.Conn, error) {
	if cfg.DialAddr == "" {
		return nil, errors.New("transport: DialAddr vazio")
	}
	ct := cfg.ConnectTimeout
	if ct == 0 {
		ct = 15 * time.Second
	}
	rt := cfg.ReadTimeout
	if rt == 0 {
		rt = 30 * time.Second
	}
	want := cfg.ExpectStatus
	if want == 0 {
		want = 101
	}

	dctx, cancel := context.WithTimeout(ctx, ct)
	defer cancel()

	var d net.Dialer
	raw, err := d.DialContext(dctx, "tcp", cfg.DialAddr)
	if err != nil {
		return nil, fmt.Errorf("transport: tcp: %w", err)
	}
	conn := raw

	if cfg.UseTLS {
		min := cfg.MinTLSVersion
		if min == 0 {
			min = tls.VersionTLS12
		}
		host, _, _ := net.SplitHostPort(cfg.DialAddr)
		sni := cfg.SNI
		if sni == "" {
			sni = host
		}
		tc := tls.Client(raw, &tls.Config{ServerName: sni, MinVersion: min, RootCAs: cfg.RootCAs})
		if err := tc.HandshakeContext(dctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("transport: tls: %w", err)
		}
		conn = tc
	}

	if cfg.Payload == "" {
		return conn, nil
	}

	host, port, _ := net.SplitHostPort(cfg.DialAddr)
	req := ExpandPayload(cfg.Payload, map[string]string{"host": host, "port": port})
	_ = conn.SetDeadline(time.Now().Add(rt))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("transport: enviar payload: %w", err)
	}
	br := bufio.NewReaderSize(conn, 4096)
	status, err := readHeader(br)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if status != want {
		conn.Close()
		return nil, fmt.Errorf("transport: resposta %d, esperado %d", status, want)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufConn{Conn: conn, r: br}, nil
}

// readHeader lê até a linha em branco (aceita CRLF ou LF) e devolve o status.
func readHeader(br *bufio.Reader) (int, error) {
	var buf bytes.Buffer
	for {
		line, err := br.ReadBytes('\n')
		buf.Write(line)
		if buf.Len() > maxHeaderBytes {
			return 0, errors.New("transport: cabeçalho de resposta grande demais")
		}
		if err != nil {
			return 0, fmt.Errorf("transport: ler resposta: %w", err)
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			break
		}
	}
	first, _, _ := strings.Cut(buf.String(), "\n")
	parts := strings.Fields(strings.TrimSpace(first))
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0, fmt.Errorf("transport: resposta inválida: %q", first)
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, fmt.Errorf("transport: status inválido: %q", parts[1])
	}
	return code, nil
}

// bufConn entrega primeiro os bytes já lidos pelo bufio (ex.: banner SSH
// que chegou junto do cabeçalho) e depois o resto da conexão.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }
