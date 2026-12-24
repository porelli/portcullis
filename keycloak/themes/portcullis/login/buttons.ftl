<#-- Copy of Keycloak 26.8.1 themes/keycloak.v2/login/buttons.ftl (Apache-2.0). The Portcullis changes
     (plan 10b, mockup keycloak.html): actionGroup is div.pc-actions (kcFormActionGroupClass; the
     horizontal flag adds pc-actions--row instead of PatternFly's flex utilities) without the extra
     form-group wrapper; the buttons take their classes from theme.properties (pc-btn …) as before.
     The macro names and parameters, and every id, name, type and extra attribute, are Keycloak's.
     Keep in sync when the Keycloak version of ghcr.io/porelli/portcullis-keycloak is upgraded. -->
<#macro actionGroup horizontal=false>
    <div class="${properties.kcFormActionGroupClass}<#if horizontal> pc-actions--row</#if>">
      <#nested>
    </div>
</#macro>

<#macro button label id="" name="" type="primary" fullWidth=true class=[] extra...>
  <button class="${properties['kcButton' + type?cap_first + 'Class']}<#if fullWidth> ${properties.kcButtonBlockClass}</#if><#list class as c> ${properties[c]}</#list>" name="${name}" id="${id}"
          type="submit" <#list extra as attrName, attrVal>${attrName}="${attrVal}"</#list>>
  ${msg(label)}
  </button>
</#macro>

<#macro buttonLink href label id="" class=["kcButtonSecondaryClass", "kcButtonBlockClass"]>
  <a id="${id}" href="${href}" class="<#list class as c>${properties[c]} </#list>">${msg(label)}</a>
</#macro>

<#macro loginButton>
  <@buttons.actionGroup>
    <@buttons.button id="kc-login" name="login" label="doLogIn" />
  </@buttons.actionGroup>
</#macro>
