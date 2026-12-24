<#-- Copy of Keycloak 26.8.1 themes/base/login/login-page-expired.ftl (Apache-2.0). The Portcullis changes: lead sentence from portcullisPageExpiredLead; actions div with two links whose text is pageExpiredMsg1/pageExpiredMsg2 (not prose + "click here"). -->
<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "header">
        ${msg("pageExpiredTitle")}
    <#elseif section = "form">
        <p id="instruction1" class="instruction">
            ${msg("portcullisPageExpiredLead")}
        </p>
        <div class="pc-actions">
            <a id="loginRestartLink" href="${url.loginRestartFlowUrl}" class="pc-btn pc-btn--primary">${msg("pageExpiredMsg1")}</a>
            <a id="loginContinueLink" href="${url.loginAction}" class="pc-btn">${msg("pageExpiredMsg2")}</a>
        </div>
    </#if>
</@layout.registrationLayout>
