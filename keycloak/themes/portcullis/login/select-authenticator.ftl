<#-- Copy of Keycloak 26.8.1 themes/keycloak.v2/login/select-authenticator.ftl (Apache-2.0). The
     Portcullis changes (plan 10b, mockup keycloak.html "Try another way"): PatternFly's data list
     (literal data-list cell classes, a div role=button with an onclick submitting
     one form per option) becomes one form #kc-select-credential-form holding ul.pc-options >
     li > button.pc-option, each a submit named authenticationExecution with the option's
     execution id (the value the stock hidden input carried), an inline icon picked from the
     option's icon class or display-name key, its name and help text. The header, the posted name
     and value and the form action are Keycloak's. Keep in sync when the Keycloak version of
     ghcr.io/porelli/portcullis-keycloak is upgraded. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout displayInfo=false; section>
<!-- template: select-authenticator.ftl -->

    <#if section = "header" || section = "show-username">
        <#if section = "header">
            ${msg("loginChooseAuthenticator")}
        </#if>
    <#elseif section = "form">

    <form id="kc-select-credential-form" action="${url.loginAction}" method="post">
    <ul class="pc-options" role="list">
        <#list auth.authenticationSelections as authenticationSelection>
            <#assign pcKind = (authenticationSelection.displayName + " " + authenticationSelection.iconCssClass)>
            <li>
                <button class="pc-option" type="submit" name="authenticationExecution" value="${authenticationSelection.authExecId}">
                    <#if pcKind?contains("passkey") || pcKind?contains("WebAuthn")>
                        <svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>
                    <#elseif pcKind?contains("otp") || pcKind?contains("OTP")>
                        <svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><rect width="14" height="20" x="5" y="2" rx="2"/><path d="M12 18h.01"/></svg>
                    <#elseif pcKind?contains("password") || pcKind?contains("Password")>
                        <svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5"/></svg>
                    <#else>
                        <svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><circle cx="11" cy="15" r="2.5"/><path d="m12.5 17 1 4-2.5-1.2L8.5 21l1-4"/></svg>
                    </#if>
                    <span class="t"><b>${msg('${authenticationSelection.displayName}')}</b><span>${msg('${authenticationSelection.helpText}')}</span></span>
                    <svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 18 6-6-6-6"/></svg>
                </button>
            </li>
        </#list>
    </ul>
    </form>

    </#if>
</@layout.registrationLayout>
