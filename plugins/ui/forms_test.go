package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/univeros/polaris.go/plugins/ui"
)

const (
	mismatch = "The two passwords do not match."
	unticked = "Tick the box to agree before you create your account."
)

// mails counts the mails sent to email: none means the page refused the form before the route ran.
func (a *app) mails(email string) int {
	n := 0
	for _, m := range a.srv.Mailer.Sent() {
		if m.To == email {
			n++
		}
	}
	return n
}

func TestSignUpAsksForThePasswordTwice(t *testing.T) {
	a := newApp(t, ui.Config{})
	b := a.browser()
	page := b.get("/auth/ui/sign-up")
	expect(t, page, 200, `<label for="password_confirm">Confirm password</label>`,
		`<input id="password_confirm" name="password_confirm" type="password" autocomplete="new-password" required minlength="`)
	if strings.Contains(page.Body.String(), "accept_terms") {
		t.Fatalf("an agreement without terms or a privacy policy to agree to:\n%s", page.Body)
	}

	for name, confirm := range map[string]string{"another": password + "x", "empty": ""} {
		rec := b.post("/auth/ui/sign-up", url.Values{"email": {"ada@example.com"}, "password": {password}, "password_confirm": {confirm}})
		expect(t, rec, 422, mismatch, `role="alert"`, `value="ada@example.com"`)
		if strings.Contains(rec.Body.String(), password) {
			t.Fatalf("%s: the password is echoed:\n%s", name, rec.Body)
		}
	}
	if n := a.mails("ada@example.com"); n != 0 {
		t.Fatalf("a refused form registered: %d mails", n)
	}

	location(t, b.post("/auth/ui/sign-up", url.Values{"email": {"ada@example.com"}, "password": {password}, "password_confirm": {password}}), "/auth/ui/check-email")
	if n := a.mails("ada@example.com"); n != 1 {
		t.Fatalf("matching passwords register: %d mails", n)
	}
}

func TestResetAsksForThePasswordTwice(t *testing.T) {
	const next = "another long passphrase"
	a := newApp(t, ui.Config{})
	a.account("ada@example.com")
	b := a.browser()
	b.get("/auth/ui/forgot")
	b.post("/auth/ui/forgot", url.Values{"email": {"ada@example.com"}})
	reset, _ := a.lastMail("ada@example.com", "password_reset")["token"].(string)
	hidden := `<input type="hidden" name="token" value="` + reset + `">`

	expect(t, b.get("/auth/ui/reset?token="+url.QueryEscape(reset)), 200, hidden, `<label for="password_confirm">Confirm password</label>`,
		`<input id="password_confirm" name="password_confirm" type="password" autocomplete="new-password" required minlength="`)
	// The token stays out of sight, as on the page the link opened, and is not spent.
	rec := b.post("/auth/ui/reset", url.Values{"token": {reset}, "new_password": {next}, "password_confirm": {next + "x"}})
	expect(t, rec, 422, mismatch, `role="alert"`, hidden)
	if strings.Contains(rec.Body.String(), next) {
		t.Fatalf("the password is echoed:\n%s", rec.Body)
	}
	// So it does when the route refuses the password; a token the route refuses is shown, to correct.
	expect(t, b.post("/auth/ui/reset", url.Values{"token": {reset}, "new_password": {"short"}, "password_confirm": {"short"}}), 422, `role="alert"`, hidden)
	expect(t, b.post("/auth/ui/reset", url.Values{"token": {"forged"}, "new_password": {next}, "password_confirm": {next}}), 401,
		`<input id="token" name="token" type="text" autocomplete="one-time-code" required maxlength="512" value="forged"`)
	expect(t, b.post("/auth/ui/reset", url.Values{"token": {reset}, "new_password": {next}, "password_confirm": {next}}), 200, "Password changed")
	b.get("/auth/ui/sign-in")
	location(t, b.post("/auth/ui/sign-in", url.Values{"email": {"ada@example.com"}, "password": {next}}), "/")
}

func TestSignUpAsksToAgreeToTheTerms(t *testing.T) {
	const (
		terms   = `<a href="https://example.com/terms" target="_blank" rel="noopener">Terms of Service</a>`
		privacy = `<a href="/privacy" target="_blank" rel="noopener">Privacy Policy</a>`
		box     = `<input type="hidden" name="accept_terms" value="0">` + "\n" +
			`<label class="choice agree"><input type="checkbox" name="accept_terms" value="1" required> `
	)
	for _, c := range map[string]struct {
		cfg  ui.Config
		want string
	}{
		"terms":   {ui.Config{TermsURL: "https://example.com/terms"}, "I agree to the " + terms + "."},
		"privacy": {ui.Config{PrivacyURL: "/privacy"}, "I agree to the " + privacy + "."},
		"both":    {ui.Config{TermsURL: "https://example.com/terms", PrivacyURL: "/privacy"}, "I agree to the " + terms + " and the " + privacy + "."},
	} {
		expect(t, newApp(t, c.cfg).browser().get("/auth/ui/sign-up"), 200, box+c.want+"</label>")
	}

	// A locale orders the sentence its own way; a text of the catalog is text, never markup.
	a := newApp(t, ui.Config{TermsURL: "https://example.com/terms", PrivacyURL: "/privacy",
		Messages: map[string]map[string]string{"pt": {"agree_both": "Li a {privacy} e os {terms} <b>"}}})
	b := a.browser()
	expect(t, b.get("/auth/ui/sign-up", func(r *http.Request) { r.Header.Set("Accept-Language", "pt") }), 200,
		box+"Li a "+privacy+" e os "+terms+" &lt;b&gt;</label>")

	form := func(accept ...string) url.Values {
		v := url.Values{"email": {"ada@example.com"}, "password": {password}, "password_confirm": {password}}
		if accept != nil {
			v["accept_terms"] = accept
		}
		return v
	}
	rec := b.post("/auth/ui/sign-up", form("0")) // the box left unticked: only the hidden field arrives
	expect(t, rec, 422, unticked, `role="alert"`, `value="ada@example.com"`, box)
	both := form("0")
	both.Set("password_confirm", "another")
	expect(t, b.post("/auth/ui/sign-up", both), 422, mismatch, unticked)
	// A form refused for something else comes back with its box still ticked, by the page or by the route.
	const ticked = `name="accept_terms" value="1" required checked>`
	wrong := form("0", "1")
	wrong.Set("password_confirm", "another")
	expect(t, b.post("/auth/ui/sign-up", wrong), 422, mismatch, ticked)
	short := form("0", "1")
	short.Set("password", "short")
	short.Set("password_confirm", "short")
	expect(t, b.post("/auth/ui/sign-up", short), 422, `role="alert"`, ticked)
	if n := a.mails("ada@example.com"); n != 0 {
		t.Fatalf("a refused form registered: %d mails", n)
	}
	location(t, b.post("/auth/ui/sign-up", form("0", "1")), "/auth/ui/check-email")
	if n := a.mails("ada@example.com"); n != 1 {
		t.Fatalf("an agreed form registers: %d mails", n)
	}
}

// A host's own sign-up.html and reset.html, written before these fields existed, post neither:
// the page checks a field only when the form carries it.
func TestFormsWithoutTheNewFieldsKeepWorking(t *testing.T) {
	a := newApp(t, ui.Config{TermsURL: "/terms", PrivacyURL: "/privacy"})
	b := a.browser()
	b.get("/auth/ui/sign-up")
	location(t, b.post("/auth/ui/sign-up", url.Values{"email": {"ada@example.com"}, "password": {password}}), "/auth/ui/check-email")
	token, _ := a.lastMail("ada@example.com", "verify_email")["token"].(string)
	expect(t, b.post("/auth/ui/verify", url.Values{"token": {token}}), 200, "Email verified")
	b.post("/auth/ui/forgot", url.Values{"email": {"ada@example.com"}})
	reset, _ := a.lastMail("ada@example.com", "password_reset")["token"].(string)
	expect(t, b.post("/auth/ui/reset", url.Values{"token": {reset}, "new_password": {"another long passphrase"}}), 200, "Password changed")
}
