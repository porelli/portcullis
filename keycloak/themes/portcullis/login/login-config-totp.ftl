<#-- Copy of Keycloak 26.8.1 themes/keycloak.v2/login/login-config-totp.ftl
     (Apache-2.0). The Portcullis changes (contract §8.1 "Authenticator-app
     codes"): the device name is prefilled "Authenticator <yyyy-MM-dd
     HH:mm:ss>" (Keycloak refuses a second credential with the same label),
     and step 1 names the apps that work with the realm policy (HmacSHA1,
     6 digits, 30 s). Plan 10b: the shared markup instead of PatternFly's
     literal classes — the steps an ol.pc-steps (numbered span.n), the apps
     pc-code chips, the manual key span.pc-code, the fields div.pc-field with
     label.pc-label (for = the input), input.pc-input and span.pc-ferr. On a
     replace (the extension sets portcullisTotpReplace) "Sign out other
     sessions" is ticked by default: password-commons' markup with
     value=true; an add (attribute absent) keeps the stock macro, unticked. Everything
     else is verbatim: the QR code (#kc-totp-secret-qr-code) and manual key
     (#kc-totp-secret-key) ids, the hidden totpSecret input and the mode
     handling (the required action's processAction reads totpSecret, totp,
     userLabel, mode and logout-sessions). Keep in sync when the Keycloak
     version of ghcr.io/porelli/portcullis-keycloak is upgraded. -->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#import "password-commons.ftl" as passwordCommons>
<#import "qr-code.ftl" as qr>
<@layout.registrationLayout displayRequiredFields=false displayMessage=!messagesPerField.existsError('totp','userLabel'); section>
<!-- template: login-config-totp.ftl -->

    <#if section = "header">
        ${msg("loginTotpTitle")}
    <#elseif section = "form">
        <ol id="kc-totp-settings" class="pc-steps">
            <li class="cur">
                <span class="n">1</span>
                <span>
                    <span class="pc-step-text">${msg("portcullisTotpStep1")}</span>
                    <ul id="kc-totp-supported-apps" class="pc-chips">
                        <#list ["Google Authenticator", "Microsoft Authenticator", "Authy", "1Password", "Bitwarden", "FreeOTP", "Aegis"] as app>
                            <li><span class="pc-code">${app}</span></li>
                        </#list>
                    </ul>
                </span>
            </li>

            <#if mode?? && mode = "manual">
                <li class="cur">
                    <span class="n">2</span>
                    <span>
                        <span class="pc-step-text">${msg("loginTotpManualStep2")}</span>
                        <span class="pc-code pc-totp-key" id="kc-totp-secret-key">${totp.totpSecretEncoded}</span>
                        <a href="${totp.qrUrl}" id="mode-barcode">${msg("loginTotpScanBarcode")}</a>
                    </span>
                </li>
                <li class="cur">
                    <span class="n">3</span>
                    <span>
                        <span class="pc-step-text">${msg("loginTotpManualStep3")}</span>
                        <ul class="pc-totp-policy">
                            <li id="kc-totp-type">${msg("loginTotpType")}: ${msg("loginTotp." + totp.policy.type)}</li>
                            <li id="kc-totp-algorithm">${msg("loginTotpAlgorithm")}: ${totp.policy.getAlgorithmKey()}</li>
                            <li id="kc-totp-digits">${msg("loginTotpDigits")}: ${totp.policy.digits}</li>
                            <#if totp.policy.type = "totp">
                                <li id="kc-totp-period">${msg("loginTotpInterval")}: ${totp.policy.period}</li>
                            <#elseif totp.policy.type = "hotp">
                                <li id="kc-totp-counter">${msg("loginTotpCounter")}: ${totp.policy.initialCounter}</li>
                            </#if>
                        </ul>
                    </span>
                </li>
            <#else>
                <li class="cur">
                    <span class="n">2</span>
                    <span>
                        <span class="pc-step-text">${msg("loginTotpStep2")}</span>
                        <@qr.qrCode id="kc-totp-secret-qr-code" content=totp.totpSecretQrCode alt=msg("loginTotpStep2")>
                            <a href="${totp.manualUrl}" id="mode-manual">${msg("loginTotpUnableToScan")}</a>
                        </@qr.qrCode>
                    </span>
                </li>
            </#if>
            <li class="cur">
                <span class="n"><#if mode?? && mode = "manual">4<#else>3</#if></span>
                <span>
                    <span class="pc-step-text">${msg("loginTotpStep3")}</span>
                    <span class="pc-sub">${msg("loginTotpStep3DeviceName")}</span>
                </span>
            </li>
        </ol>

        <form action="${url.loginAction}" class="${properties.kcFormClass!}" id="kc-totp-settings-form" method="post" novalidate="novalidate">
            <div class="${properties.kcFormGroupClass!}">
                <label class="${properties.kcLabelClass!}" for="totp">${msg("authenticatorCode")}<span class="${properties.kcInputRequiredClass!}" aria-hidden="true">&#42;</span></label>
                <input class="${properties.kcInputClass!} pc-input--mono" type="text" required id="totp" name="totp" autocomplete="one-time-code"
                       aria-invalid="<#if messagesPerField.existsError('totp')>true</#if>"
                       inputmode="numeric"
                />
                <#if messagesPerField.existsError('totp')>
                    <span id="input-error-otp-code" class="${properties.kcInputErrorMessageClass!} kc-feedback-text" aria-live="polite">
                        ${messagesPerField.get('totp')}
                    </span>
                </#if>
                <input type="hidden" id="totpSecret" name="totpSecret" value="${totp.totpSecret}" />
                <#if mode??><input type="hidden" id="mode" name="mode" value="${mode}"/></#if>
            </div>
            <div class="${properties.kcFormGroupClass!}">
                <label class="${properties.kcLabelClass!}" for="userLabel">${msg("loginTotpDeviceName")}<#if totp.otpCredentials?size gte 1><span class="${properties.kcInputRequiredClass!}" aria-hidden="true">&#42;</span></#if></label>
                <input class="${properties.kcInputClass!}" type="text" id="userLabel" name="userLabel" autocomplete="off"
                       value="${msg("portcullisTotpDeviceDefault")} ${.now?string("yyyy-MM-dd HH:mm:ss")}"
                       aria-invalid="<#if messagesPerField.existsError('userLabel')>true</#if>"
                />
                <#if messagesPerField.existsError('userLabel')>
                    <span id="input-error-otp-label" class="${properties.kcInputErrorMessageClass!} kc-feedback-text" aria-live="polite">
                        ${messagesPerField.get('userLabel')}
                    </span>
                </#if>
            </div>

            <div class="${properties.kcFormGroupClass!}">
                <#if portcullisTotpReplace!false>
                    <#-- A replace (the extension's attribute): password-commons'
                         markup with the box ticked: a replaced app is usually a
                         lost or compromised device. -->
                    <div id="kc-form-options" class="${properties.kcFormOptionsClass!}">
                        <div class="${properties.kcFormOptionsWrapperClass!}">
                            <@field.checkbox name="logout-sessions" label=msg("logoutOtherSessions") value=true />
                        </div>
                    </div>
                <#else>
                    <@passwordCommons.logoutOtherSessions/>
                </#if>
            </div>

            <#if isAppInitiatedAction??>
                <@buttons.actionGroup horizontal=true>
                    <@buttons.button id="saveTOTPBtn" label="doSubmit" />
                    <@buttons.button id="cancelTOTPBtn" name="cancel-aia" label="doCancel" type="secondary" value="true" />
                </@buttons.actionGroup>
            <#else>
                <@buttons.actionGroup>
                    <@buttons.button id="saveTOTPBtn" label="doSubmit" />
                </@buttons.actionGroup>
            </#if>
        </form>
    </#if>
</@layout.registrationLayout>
