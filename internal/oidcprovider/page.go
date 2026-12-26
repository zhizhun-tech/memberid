package oidcprovider

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/pagefooter"
)

//go:embed *.html *.css
var pageFiles embed.FS

var (
	loginPage           = withSignInForms(pagefooter.Parse(pageFiles, "login.html"))
	accountCenterPage   = withSignInForms(accountTemplate("account_center.html"))
	accountPage         = accountTemplate("account.html")
	accountHomePage     = accountTemplate("account_home.html")
	accountPasswordPage = accountTemplate("account_password.html")
	phoneAccountPage    = accountTemplate("account_phone.html")
	signInsPage         = accountTemplate("account_sign_ins.html")
	logoutPage          = accountTemplate("logout.html")
)

type accountNavigation struct {
	Current, MemberID, Name, OrgID, OrgName string
}

func withSignInForms(page *template.Template) *template.Template {
	return template.Must(page.ParseFS(pageFiles, "login_entry.css", "login_entry.html", "account_list.html"))
}

func accountTemplate(name string) *template.Template {
	return template.Must(pagefooter.Parse(pageFiles, name).ParseFS(pageFiles, "account.css", "account_layout.html"))
}

func writeHTMLPage(w http.ResponseWriter, page *template.Template, data any) {
	writeHTMLPageStatus(w, page, data, http.StatusOK)
}

func writeHTMLPageStatus(w http.ResponseWriter, page *template.Template, data any, status int) {
	var body bytes.Buffer
	if err := page.Execute(&body, data); err != nil {
		http.Error(w, "Unable to display this page.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

type memberChoice struct{ ID, Label string }
type methodChoice struct {
	Key, Method, Account, Time string
	Selected                   bool
}
type signInGroup struct {
	Active, Stale              bool
	MemberID, OrgID, MemberKey string
	Name, OrgName              string
	ShowID                     bool
	Methods                    []methodChoice
}

func maskedPhone(number string) string {
	if phone, err := identity.NormalizePhone(number); err == nil {
		return phone[3:6] + "****" + phone[10:]
	}
	return ""
}

func (service *Service) signInLabel(r *http.Request, verified identity.Verification) (method, account string, err error) {
	factor := verified.Factor
	switch factor.Type {
	case "phone":
		method = "Phone verified by SMS"
		account = maskedPhone(factor.Subject)
	case "password":
		method = "Password verified"
		suffix, err := service.store.OrganizationLoginSuffix(r.Context(), factor.OrganizationID)
		if err != nil {
			return "", "", err
		}
		account = factor.Subject + "@" + suffix
	case "dingtalk":
		method, account = "DingTalk verified", verified.ProviderName
	case "feishu":
		method, account = "Feishu verified", verified.ProviderName
	default:
		method = "Account verified"
	}
	return method, account, nil
}

type pageData struct {
	ActiveMember                                                   *accountNavigation
	Recheck                                                        string
	SignIns                                                        []signInGroup
	Footer                                                         []config.FooterItem
	Request                                                        *authorizationRequest
	Scopes                                                         []string
	ApplicationName, Message, Nonce                                string
	PublisherDomain                                                string
	Action, SelectedMemberID                                       string
	Members                                                        []memberChoice
	VerificationLabel, AccountLabel                                string
	NoEligibleMember                                               bool
	Verified, Pending, PhonePending, FactorClient, ConsentRequired bool
	Direct                                                         bool
	PhoneEnabled, ProviderEnabled, OrganizationRestricted          bool
	OrganizationRequired, PasswordEnabled                          bool
	OrganizationValue                                              string
	RecentOrganizations                                            []recentOrganization
	EntryPanel                                                     string
	OrganizationChooser                                            string
	LinkIntent                                                     bool
	SMSRetry                                                       int
	PasswordUsername, PasswordSuffix                               string
	ProviderOrganizationID, ProviderOrganizationName               string
	Providers                                                      []identity.Provider
}

func (service *Service) renderLogin(w http.ResponseWriter, r *http.Request, request *authorizationRequest, client loginPolicy, message string) {
	service.renderLoginPage(w, r, request, client, message, nil)
}

func (service *Service) renderLoginPage(w http.ResponseWriter, r *http.Request, request *authorizationRequest, client loginPolicy, message string, options []signInOption) {
	members, err := service.members(r, request, client)
	if err != nil {
		service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
		return
	}
	if len(request.APIAccess) > 0 && len(members) == 1 && !service.prepareAPIConsent(w, r, request, members[0], &client) {
		return
	}
	required := !client.registration.Preauthorized || slices.Contains(request.prompts(), "consent")
	if len(members) == 1 {
		required, err = service.consentNeeded(r.Context(), request, client, members[0].ID, members[0].OrganizationID)
		if err != nil {
			service.loginFailure(w, 503, "Approval unavailable")
			return
		}
	}
	choices := []memberChoice{}
	for _, member := range members {
		organization, err := service.store.Organization(r.Context(), identity.ParseKey[identity.Organization](member.OrganizationID))
		if err != nil {
			service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
			return
		}
		choices = append(choices, memberChoice{member.ID, organization.DisplayName + " — " + member.DisplayName})
	}
	verified := request.Verification != nil
	if !verified && request.phonePending() && request.ChallengeID == "" && message == "" {
		message = "Phone verification is pending. Cancel verification to start again."
	}
	applicationName := client.displayName
	if applicationName == "" {
		applicationName = client.registration.ID
	}
	data := pageData{
		Footer:   service.configuration.Footer.Items,
		SMSRetry: request.smsRetrySeconds,
		Request:  request, ApplicationName: applicationName, Scopes: slices.Clone(client.registration.IdentityInformation), Message: message,
		// A failed external callback renders this page on a GET-only endpoint.
		Action: organizationLoginPath(request.ProviderOrganizationID), Nonce: config.RandomSecret(), Members: choices, Verified: verified, Direct: request.ClientID == "",
		NoEligibleMember:     verified && client.registration.SubjectKind == "member" && len(choices) == 0,
		OrganizationRequired: client.registration.SubjectKind == "member" && loginOrganizationID(request, client) == "" && !verified,
		Pending:              request.phonePending() || request.externalPending(), PhonePending: request.ChallengeID != "",
		PhoneEnabled: service.phone != nil, ProviderEnabled: client.registration.SubjectKind == "member" && (service.dingtalk != nil || service.feishu != nil),
		OrganizationRestricted: client.registration.OrganizationID != "", ProviderOrganizationID: client.registration.OrganizationID,
		FactorClient: client.registration.SubjectKind == "factor", ConsentRequired: required,
	}
	if data.OrganizationRequired {
		data.RecentOrganizations = service.recentOrganizations(r)
		switch r.PostForm.Get("action") {
		case "choose-organization":
			data.OrganizationValue = r.PostForm.Get("organization")
			data.EntryPanel = "organization-form"
		case "password":
			data.EntryPanel = "password-form"
		}
	}
	if request.ClientID != "" && (required || len(request.APIAccess) > 0 || request.ExplicitResources) {
		if err := service.store.Database().QueryRow(r.Context(),
			"SELECT coalesce((SELECT name FROM application_publishers WHERE application_id=$1),'')",
			identity.ParseRuntimeUUID(request.ClientID)).Scan(&data.PublisherDomain); err != nil {
			service.loginFailure(w, http.StatusServiceUnavailable, "Approval unavailable")
			return
		}
	}
	if data.OrganizationRequired && (data.Direct || message != "") {
		if data.Direct {
			options, err = service.personalOptions(r, request.CSRF)
		} else {
			options, err = service.signInOptions(r, request, client)
		}
		if err != nil {
			service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
			return
		}
	}
	if data.Direct && request.SelectedMemberID != "" && request.Fresh {
		active, ok := service.activeMember(r)
		if !ok || active.ID != request.SelectedMemberID {
			service.loginFailure(w, http.StatusForbidden, errAccountChanged.Error())
			return
		}
		data.Recheck = active.DisplayName + " · " + active.ID
	}
	var active, activeFactor string
	var stale bool
	if data.Direct {
		selected := service.selection(r)
		for _, o := range options {
			if o.session.hash != selected.hash {
				continue
			}
			current := selected.memberID
			if current == "" {
				current = o.session.memberID
			}
			if o.member.ID == current {
				active, activeFactor = current, o.session.verified.Factor.ID
				stale = !service.freshAccountSession(accountSession{verified: o.session.verified})
				break
			}
		}
		options = distinctMethods(options)
	}
	groups := map[string]int{}
	labels := map[[2]string]int{}
	for _, option := range options {
		m := option.member
		subject := m.ID
		if subject == "" {
			subject = option.session.verified.Factor.ID
		}
		index, ok := groups[subject]
		if !ok {
			group := signInGroup{
				MemberID: m.ID, OrgID: m.OrganizationID, Name: m.DisplayName,
				Active: active != "" && active == m.ID, Stale: stale,
			}
			if m.ID != "" {
				org, err := service.store.Organization(r.Context(), identity.ParseKey[identity.Organization](m.OrganizationID))
				if err != nil {
					service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
					return
				}
				group.OrgName = org.DisplayName
				label := [2]string{group.Name, group.OrgName}
				if previous, exists := labels[label]; exists {
					data.SignIns[previous].ShowID = true
					group.ShowID = true
				}
				labels[label] = len(data.SignIns)
				if group.Active {
					data.ActiveMember = &accountNavigation{Current: "accounts", MemberID: m.ID}
				}
			}
			index = len(data.SignIns)
			groups[subject] = index
			data.SignIns = append(data.SignIns, group)
		}
		verified := option.session.verified
		method, account, err := service.signInLabel(r, verified)
		if err != nil {
			service.organizationFailure(w, err)
			return
		}
		group := &data.SignIns[index]
		if m.ID != "" && group.MemberKey == "" {
			group.MemberKey = option.key
		}
		group.Methods = append(group.Methods, methodChoice{Key: option.key, Method: method, Account: account, Time: verified.AuthenticatedAt.UTC().Format("2006-01-02 15:04:05 UTC"), Selected: group.Active && verified.Factor.ID == activeFactor})
	}
	if org := loginOrganizationID(request, client); request.SAML != nil && org != "" {
		sp := identity.SAMLServiceProvider{ID: request.SAML.ServiceProviderID}
		disclosure, err := sp.SAMLDisclosureForUse(r.Context(), service.store.Database(), org, request.SAML.AdmissionOrder)
		if err != nil {
			service.organizationFailure(w, err)
			return
		}
		for _, attribute := range disclosure.Attributes {
			data.Scopes = append(data.Scopes, attribute)
		}
		if client.usernameTemplates[org] != "" {
			data.Scopes = append(data.Scopes, "Username")
		}
		sources, err := disclosure.AdditionalSources(r.Context(), service.store.Database(), org, client.usernameTemplates[org] != "")
		if err != nil {
			service.organizationFailure(w, err)
			return
		}
		for _, source := range sources {
			data.Scopes = append(data.Scopes, source)
		}
	}
	if request.SAML == nil && len(choices) == 1 {
		data.SelectedMemberID = choices[0].ID
	}
	if !data.OrganizationRestricted {
		data.ProviderOrganizationID = request.ProviderOrganizationID
	}
	if verified {
		data.VerificationLabel, data.AccountLabel, err = service.signInLabel(r, *request.Verification)
		if err != nil {
			service.organizationFailure(w, err)
			return
		}
	} else if client.registration.SubjectKind == "member" {
		data.PasswordEnabled, err = service.store.HasPasswordCredentials(r.Context(), loginOrganizationID(request, client))
		if err != nil {
			service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
			return
		}
		if data.ProviderOrganizationID != "" {
			data.OrganizationChooser = request.chooserURL
			if data.Direct && r.Method == http.MethodGet && strings.HasPrefix(request.ID, "direct.") && !request.Fresh {
				data.OrganizationChooser = "/login#entry"
			}
			data.PasswordSuffix, err = service.store.OrganizationLoginSuffix(r.Context(), data.ProviderOrganizationID)
			if err != nil {
				service.organizationFailure(w, err)
				return
			}
		}
		if value := r.PostForm.Get("username"); r.PostForm.Get("action") == "password" && value != "" {
			name, suffix, qualified := splitPasswordLoginName(value)
			data.PasswordUsername = name
			if qualified {
				data.PasswordUsername += "@" + suffix
			} else if data.PasswordSuffix != "" {
				data.PasswordUsername += "@" + data.PasswordSuffix
			}
		}
	}
	policy, err := client.authentication(r.Context(), service.store.Database(), request, data.ProviderOrganizationID)
	if err != nil {
		service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
		return
	}
	if policy != nil {
		data.PhoneEnabled = data.PhoneEnabled && policy.Allows("phone", "")
		data.PasswordEnabled = data.PasswordEnabled && policy.Allows("password", "")
	}
	if data.ProviderOrganizationID != "" {
		ctx := r.Context()
		organization, err := service.store.Organization(ctx, identity.ParseKey[identity.Organization](data.ProviderOrganizationID))
		if err != nil {
			service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
			return
		}
		data.ProviderOrganizationName = organization.DisplayName
		if data.Direct && !verified && !data.Pending && !request.Fresh {
			if active, ok := service.activeMember(r); ok {
				data.ActiveMember = &accountNavigation{MemberID: active.ID, Name: active.DisplayName, OrgID: active.OrganizationID}
			} else {
				data.LinkIntent = r.URL.Query().Get("link") == "1"
			}
		}
		if !verified && data.ProviderEnabled && organization.Status == "enabled" {
			providers, err := service.store.Providers(ctx, organization.ID)
			if err != nil {
				service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
				return
			}
			for _, provider := range providers {
				if (policy == nil || policy.Allows(provider.Type, provider.ID)) && provider.Enabled && provider.AuthorizationStatus == "active" &&
					(provider.Type == "feishu" && service.feishu != nil || provider.Type == "dingtalk" && service.dingtalk != nil) {
					data.Providers = append(data.Providers, provider)
				}
			}
		}
	}
	if !data.OrganizationRequired && !verified && !data.Pending && !data.PhoneEnabled && !data.PasswordEnabled && len(data.Providers) == 0 && data.Message == "" {
		data.Message = "No sign-in methods have been configured. Contact your administrator."
		if policy != nil {
			data.Message = "No permitted sign-in method is currently available. Contact your administrator."
		}
	}
	formTargets := []string{"'self'"}
	if client.registration.ReturnURI != "" {
		target, err := url.Parse(client.registration.ReturnURI)
		if err == nil {
			formTargets = append(formTargets, target.Scheme+"://"+target.Host)
		}
	}
	if data.ProviderEnabled && service.dingtalk != nil {
		formTargets = append(formTargets, "https://login.dingtalk.com")
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+data.Nonce+"'; script-src 'nonce-"+data.Nonce+"'; connect-src 'self'; form-action "+strings.Join(formTargets, " ")+"; base-uri 'none'; frame-ancestors 'none'")
	if data.Direct && len(data.SignIns) != 0 {
		// Keep the selected account visible on the first page of long lists.
		for i, group := range data.SignIns {
			if group.Active {
				copy(data.SignIns[1:i+1], data.SignIns[:i])
				data.SignIns[0] = group
				break
			}
		}
		writeHTMLPage(w, accountCenterPage, data)
		return
	}
	writeHTMLPage(w, loginPage, data)
}
