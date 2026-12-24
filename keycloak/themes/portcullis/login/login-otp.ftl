<#-- Copy of Keycloak 26.8.1 themes/keycloak.v2/login/login-otp.ftl (Apache-2.0). The Portcullis
     changes (plan 10b, mockup keycloak.html "Authenticator app code"): with more than one app, the
     PatternFly tiles (a div per app with an onclick, the inline toggleOTP script and the hidden
     selectedCredentialId it filled) become fieldset.pc-choices#selectedCredentialId of
     label.pc-choice#kc-otp-credential-<n> radios named selectedCredentialId (the stock selection
     checked), which post the same name and value without script; with one app the hidden
     #selectedCredentialId input stays as stock (never both: Keycloak reads the first value).
     The code field, the button, the form id and action are Keycloak's. Keep in sync when the
     Keycloak version of ghcr.io/porelli/portcullis-keycloak is upgraded. -->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('totp'); section>
<!-- template: login-otp.ftl -->

    <#if section="header">
        ${msg("doLogIn")}
    <#elseif section="form">
        <form id="kc-otp-login-form" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post">
            <#if otpLogin.userOtpCredentials?size gt 1>
                <fieldset class="pc-choices" id="selectedCredentialId">
                    <legend>${msg("portcullisWhichAuthenticatorApp")}</legend>
                    <#list otpLogin.userOtpCredentials as otpCredential>
                        <label id="kc-otp-credential-${otpCredential?index}" class="pc-choice">
                            <input type="radio" name="selectedCredentialId" value="${otpCredential.id}"<#if otpCredential.id == (otpLogin.selectedCredentialId!'')> checked</#if>>
                            <span>${otpCredential.userLabel}</span>
                        </label>
                    </#list>
                </fieldset>
            <#else>
                <input id="selectedCredentialId" type="hidden" name="selectedCredentialId" value="${otpLogin.selectedCredentialId!''}">
            </#if>

            <@field.input name="otp" label=msg("loginOtpOneTime") autocomplete="one-time-code" fieldName="totp" autofocus=true />

            <@buttons.loginButton />
        </form>
    </#if>
</@layout.registrationLayout>
