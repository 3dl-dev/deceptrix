package enrol

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client is the agent's side of the enrolment transport (CONTRACTS §2): JSON over the controller's
// enrolment service (TLS in the field; plain HTTP on loopback for tests). It carries no state about the
// fakes; the caller holds the enrolment and the id->plaintext secrets, and discards them after planting.
type Client struct {
	BaseURL  string // e.g. https://controller.lab:8443 -- no trailing slash
	HTTP     *http.Client
	Identity string // which laptop this is, from Join; sent with every other call
}

// NewClient builds a Client with a sane default timeout. Pass a custom *http.Client (e.g. with a pinned
// TLS config) by setting the field directly.
func NewClient(baseURL string) *Client {
	return &Client{BaseURL: baseURL, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// NewPinnedClient builds the Client the product uses. It speaks only TLS, and only to the controller whose
// public key hashes to pin (SHA-256 of its SubjectPublicKeyInfo, in hex), which the operator hands over with
// the one-time code. No certificate authority is asked, so neither the customer's certificates nor the
// laptop's clock can strand an agent. Redirects are refused: they would carry the identity elsewhere.
func NewPinnedClient(baseURL, pin string) (*Client, error) {
	want, err := hex.DecodeString(pin)
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("enrol: the controller's pin must be 64 hex characters")
	}
	if !strings.HasPrefix(baseURL, "https://") {
		return nil, errors.New("enrol: the controller's address must start with https://")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // the pin below decides instead, on every connection
		VerifyConnection: func(state tls.ConnectionState) error {
			got := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(got[:], want) != 1 {
				return errors.New("enrol: this is not our controller: its key does not match the pin")
			}
			return nil
		},
	}
	c := NewClient(baseURL)
	c.HTTP.Transport = transport
	c.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// Joined is the controller's reply to a one-time code: the laptop's name as the operator gave it, and the
// identity to present from now on. The caller keeps the identity where only the service can read it.
type Joined struct {
	Laptop   string `json:"laptop"`
	Identity string `json:"identity"`
}

// Join trades a one-time code for this laptop's identity (/join) and uses it from here on.
func (c *Client) Join(code string) (Joined, error) {
	var j Joined
	if err := c.post("/join", map[string]string{"code": code}, &j); err != nil {
		return Joined{}, err
	}
	if j.Identity == "" {
		return Joined{}, errors.New("enrol: the controller sent no identity")
	}
	c.Identity = j.Identity
	return j, nil
}

// CookieGrant is the controller's per-cookie-fake reply: the seed-derived cookie NAME to plant under, and
// the decoy session token to plant as its value. Both are controller-supplied because the agent holds no
// secret and so cannot derive the name itself; the site derives the same name from the secret, and a cookie
// planted under any other name is silently ignored on the ride (the ESESSIONID no-op the live run caught).
type CookieGrant struct {
	Name  string `json:"name"`
	Token string `json:"token"`
}

// LoginForm is the controller's per-password-fake reply: the login form metadata to plant the fake login
// under, assembled by the controller's serve layer (the path and field names are seed-derived; the scheme,
// authority and exact realm form are a deployment fact only the served site knows). The agent plants these
// verbatim and never assembles them itself -- the same single-source rule as the cookie name, so a plant
// can never record an origin/realm the site did not actually serve.
type LoginForm struct {
	OriginURL     string `json:"origin_url"`
	SignonRealm   string `json:"signon_realm"`
	UsernameField string `json:"username_element"`
	PasswordField string `json:"password_element"`
}

// Accepted is the controller's reply to /enrol. For each cookie fake Cookies carries its seed-derived name
// and decoy token; for each password fake Logins carries its assembled login form (entries ONLY for the
// matching store). Tokens is the deprecated flat id->token alias the controller populates alongside Cookies
// for one release so an older agent keeps working; new code reads Cookies. When Accepted is false the agent
// plants nothing and Reason says why (e.g. a plaintext credential was detected on the wire).
type Accepted struct {
	Accepted bool                   `json:"accepted"`
	Cookies  map[string]CookieGrant `json:"cookies,omitempty"`
	Logins   map[string]LoginForm   `json:"logins,omitempty"`
	Tokens   map[string]string      `json:"tokens,omitempty"` // deprecated flat alias; one release
	Reason   string                 `json:"reason,omitempty"`
}

// cookieGrant returns the name and token for a cookie fake id, preferring the nested Cookies (current
// contract) and falling back to the deprecated flat Tokens for the token value. The name has no flat
// fallback here; the driver falls back to the spec's own CookieName while the controller rolls out Cookies.
func (a Accepted) cookieGrant(id string) (name, token string) {
	if g, ok := a.Cookies[id]; ok {
		return g.Name, g.Token
	}
	return "", a.Tokens[id]
}

// Enrol POSTs the enrolment to /enrol and returns the controller's decision. A false Accepted is a valid
// answer, not an error: the caller inspects it and plants nothing. A transport or non-2xx failure is an
// error (and the caller likewise plants nothing).
func (c *Client) Enrol(e Enrolment) (Accepted, error) {
	var a Accepted
	if err := c.post("/enrol", e, &a); err != nil {
		return Accepted{}, err
	}
	return a, nil
}

// Planted records the id->native-handle map with the controller (/planted) after the agent has planted,
// so a later survey can subtract `ours`. Handles are opaque strings: a cookie/password rowid as a decimal
// string, a Credential Manager target name as-is. The agent is what parses a handle back per store.
func (c *Client) Planted(laptop, user string, handles map[string]string) error {
	body := struct {
		Laptop  string            `json:"laptop"`
		User    string            `json:"user"`
		Handles map[string]string `json:"handles"`
	}{laptop, user, handles}
	return c.post("/planted", body, nil)
}

// Forget tells the controller to drop the given enrolment ids (/forget) when a plant failed after the
// controller already accepted it (CONTRACTS §2). The ids are the agent-minted globally-unique tokens.
func (c *Client) Forget(ids []string) error {
	body := struct {
		IDs []string `json:"ids"`
	}{ids}
	return c.post("/forget", body, nil)
}

// Descriptor is the enrol context the controller sends back with a lifecycle order: who the fake is, with
// NO timestamps (the /enrol wire omits dates -- they are plant-local -- so the controller never held any to
// return). On a refresh the agent invents fresh plausible dates itself, as it did at plant.
type Descriptor struct {
	Service string `json:"service"`
	User    string `json:"user"`
	Store   string `json:"store"`
	Laptop  string `json:"laptop"`
}

// RefreshOrder asks the agent to keep a planted fake current (e.g. a cookie near expiry): patch the dates
// of the row at Handle in Store in place, keeping the encrypted value, and re-report the handle via
// /planted (which clears the order). RemoveOrder asks the agent to un-plant: delete the row at Handle and
// /forget the id (which clears it). CONTRACTS §2.
type RefreshOrder struct {
	ID     string     `json:"id"`
	Store  string     `json:"store"`
	Handle string     `json:"handle"`
	Record Descriptor `json:"record"`
}

type RemoveOrder struct {
	ID     string `json:"id"`
	Store  string `json:"store"`
	Handle string `json:"handle"`
}

// Orders is the controller's reply to GET /orders: the planted-fake lifecycle work waiting for this agent.
type Orders struct {
	Refresh []RefreshOrder `json:"refresh"`
	Remove  []RemoveOrder  `json:"remove"`
}

// Orders fetches the pending lifecycle work (GET /orders). The acks reuse /planted (refresh) and /forget
// (remove), so there is no new ack endpoint.
func (c *Client) Orders() (Orders, error) {
	var o Orders
	if err := c.send(http.MethodGet, "/orders", nil, &o); err != nil {
		return Orders{}, err
	}
	return o, nil
}

// post marshals req to JSON, POSTs it to BaseURL+path, and decodes a 2xx body into out (nil to ignore).
func (c *Client) post(path string, req, out any) error {
	buf, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return c.send(http.MethodPost, path, bytes.NewReader(buf), out)
}

// send makes one call, with our identity if we have joined, and decodes a 2xx body into out (nil to ignore).
func (c *Client) send(method, path string, body io.Reader, out any) error {
	req, err := http.NewRequest(method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Identity != "" {
		req.Header.Set("Authorization", "Bearer "+c.Identity)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("enrol: %s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(reply))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(reply, out); err != nil {
		return fmt.Errorf("enrol: %s %s: decode reply: %w", method, path, err)
	}
	return nil
}
