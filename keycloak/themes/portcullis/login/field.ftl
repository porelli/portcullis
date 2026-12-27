<#-- Copy of Keycloak 26.8.1 themes/keycloak.v2/login/field.ftl (Apache-2.0). The Portcullis changes
     (plan 10b, mockup keycloak.html): the shared field markup (portcullis-base.css) instead of
     PatternFly's: div.pc-field > label.pc-label (span.pc-req), the input itself class pc-input (no
     wrapping span), the password row div.pc-pw with its toggle button (data-password-toggle,
     aria-controls; the icon an empty span keycloak.v2's passwordVisibility.js re-classes), the
     error span.pc-ferr.kc-feedback-text (keycloak.v2 maps kcInputErrorMessageClass to
     kc-feedback-text too) with an icon, the check box label.pc-check. The macro names and
     parameters, and every id, name, value, aria-invalid, autocomplete and autofocus, are Keycloak's.
     Keep in sync when the Keycloak version of ghcr.io/porelli/portcullis-keycloak is upgraded. -->
<#macro group name label error="" required=false>

<div class="${properties.kcFormGroupClass}">
    <label for="${name}" class="${properties.kcLabelClass}">${label}<#if required><span class="${properties.kcInputRequiredClass}" aria-hidden="true">&#42;</span></#if></label>

    <#nested>

    <div id="input-error-container-${name}" class="pc-ferr-slot">
        <#if error?has_content>
            <span class="${properties.kcInputErrorMessageClass} kc-feedback-text" id="input-error-${name}" aria-live="polite"><svg class="ic sm" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg>${error}</span>
        </#if>
    </div>
</div>

</#macro>

<#macro errorIcon error="">
  <#-- The error's icon is in the message (group above); nothing beside the input. -->
</#macro>

<#macro input name label value="" required=false autocomplete="off" fieldName=name error=messagesPerField.get(fieldName) autofocus=false>
  <@group name=name label=label error=error required=required>
        <input class="${properties.kcInputClass}<#if autocomplete == "one-time-code"> pc-input--mono</#if>" id="${name}" name="${name}" value="${value}" type="text" autocomplete="${autocomplete}" <#if autofocus>autofocus</#if>
                <#if autocomplete == "one-time-code">inputmode="numeric"</#if>
                aria-invalid="<#if error?has_content>true</#if>"/>
        <@errorIcon error=error/>
  </@group>
</#macro>

<#macro password name label value="" required=false forgotPassword=false fieldName=name error=messagesPerField.get(fieldName) autocomplete="off" autofocus=false>
  <@group name=name label=label error=error required=required>
    <div class="pc-pw">
          <input class="${properties.kcInputClass}" id="${name}" name="${name}" value="${value}" type="password" autocomplete="${autocomplete}" <#if autofocus>autofocus</#if>
                  aria-invalid="<#if error?has_content>true</#if>"/>
          <@errorIcon error=error/>
        <button class="${properties.kcFormPasswordVisibilityButtonClass}" type="button" aria-label="${msg('showPassword')}"
                aria-controls="${name}" data-password-toggle
                data-icon-show="${properties.kcFormPasswordVisibilityIconShow}" data-icon-hide="${properties.kcFormPasswordVisibilityIconHide}"
                data-label-show="${msg('showPassword')}" data-label-hide="${msg('hidePassword')}" id="${name}-show-password">
            <span class="${properties.kcFormPasswordVisibilityIconShow}" aria-hidden="true"></span>
        </button>
    </div>
    <div class="pc-field-extra" aria-live="polite">
            <#-- Additional helper items -->
            <#nested>
            <#if forgotPassword>
                <span class="${properties.kcInputHelperTextClass}">
                    <a href="${url.loginResetCredentialsUrl}">${msg("doForgotPassword")}</a>
                </span>
            </#if>
    </div>

  </@group>
</#macro>

<#macro clipboard name label ariaLabel=label value="" readonly=true>
  <@group name=name label=label>
    <div class="pc-clipboard" id="kc-${name}-clipboard">
        <div class="pc-pw">
            <button
              class="${properties.kcFormPasswordVisibilityButtonClass}"
              type="button"
              aria-label="${msg("code-clipboard-label")}"
              aria-expanded="false"
              aria-controls="kc-${name}-content"
              data-icon-expanded-class="${properties.kcAngleDownIconClass}"
              data-icon-collapsed-class="${properties.kcAngleRightIconClass}"
              data-expanded-class="${properties.kcExpandedClass}"
              id="kc-${name}-toggle"
            >
              <span id="kc-${name}-toggle-icon" class="${properties.kcAngleRightIconClass}" aria-hidden="true"></span>
            </button>
              <input
                class="${properties.kcInputClass} pc-input--mono"
                id="${name}"
                name="${name}"
                value="${value}"
                type="text"
                <#if readonly>readonly</#if>
                aria-label="${ariaLabel}"
              />
            <button
              class="${properties.kcFormPasswordVisibilityButtonClass}"
              type="button"
              aria-label="${msg("code-copy-label")}"
              data-icon-success="${properties.kcCheckIconClass}"
              data-icon-failure="${properties.kcInputErrorIconClass}"
              data-success-label="${msg("code-copy-success")}"
              data-failure-label="${msg("code-copy-failure")}"
              id="kc-${name}-copy-button"
            >
              <span id="kc-${name}-copy-icon" class="${properties.kcCopyIconClass}" aria-hidden="true"></span>
            </button>
        </div>
      <div class="pc-clipboard-content" id="kc-${name}-content" hidden>
        <pre><code aria-label="${ariaLabel}">${value}</code></pre>
      </div>
    </div>
  </@group>
</#macro>

<#macro checkbox name label value=false required=false>
    <label for="${name}" class="${properties.kcCheckboxClass}">
      <input
        type="checkbox"
        id="${name}"
        name="${name}"
        <#if value>checked</#if>
      />
      <span>${label}</span>
      <#if required>
        <span class="${properties.kcInputRequiredClass}" aria-hidden="true">&#42;</span>
      </#if>
    </label>
</#macro>
