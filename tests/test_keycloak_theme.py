#!/usr/bin/env python3
"""Test that the Keycloak login theme uses the shared Portcullis classes."""
import os
import re
import unittest
from pathlib import Path

# Keycloak 26.8.1 keycloak.v2/login/theme.properties: every kc*Class key with a pf- value
PARENT_PF_KEYS = [
    'kcAlertClass',
    'kcAlertDescriptionClass',
    'kcAlertIconClass',
    'kcAlertTitleClass',
    'kcAuthenticatorDefaultClass',
    'kcAuthenticatorOTPClass',
    'kcAuthenticatorPasswordClass',
    'kcAuthenticatorRecoveryAuthnCodesClass',
    'kcAuthenticatorWebAuthnClass',
    'kcAuthenticatorWebAuthnPasswordlessClass',
    'kcButtonBlockClass',
    'kcButtonClass',
    'kcButtonLinkClass',
    'kcButtonPrimaryClass',
    'kcButtonSecondaryClass',
    'kcCheckboxClass',
    'kcCheckboxInputClass',
    'kcCheckboxLabelClass',
    'kcCheckboxLabelRequiredClass',
    'kcCodeClipboardCopyClass',
    'kcCodeClipboardCopyContentClass',
    'kcCodeClipboardCopyGroupClass',
    'kcContentWrapperClass',
    'kcDarkModeClass',
    'kcExpandedClass',
    'kcFormActionGroupClass',
    'kcFormClass',
    'kcFormControlUtilClass',
    'kcFormGroupClass',
    'kcFormGroupLabelClass',
    'kcFormHelperTextClass',
    'kcFormLabelClass',
    'kcFormLabelTextClass',
    'kcFormPasswordVisibilityButtonClass',
    'kcFormReadOnlyClass',
    'kcFormSocialAccountListButtonClass',
    'kcFormSocialAccountListButtonDisabledClass',
    'kcFormSocialAccountListClass',
    'kcFormSocialAccountListGridClass',
    'kcFormSocialAccountListItemClass',
    'kcFormSocialAccountNameClass',
    'kcInputClass',
    'kcInputErrorIconStatusClass',
    'kcInputErrorMessageClass',
    'kcInputGroupItemClass',
    'kcInputHelperTextClass',
    'kcInputHelperTextItemClass',
    'kcInputHelperTextItemTextClass',
    'kcInputRequiredClass',
    'kcLabelClass',
    'kcListClass',
    'kcLoginClass',
    'kcLoginOTPListClass',
    'kcLoginOTPListItemHeaderClass',
    'kcLoginOTPListItemIconBodyClass',
    'kcLoginOTPListItemTitleClass',
    'kcLoginOTPListSelectedClass',
    'kcMarginTopClass',
    'kcPanelClass',
    'kcPanelMainBodyClass',
    'kcPanelMainClass',
    'kcSelectAuthListClass',
    'kcSelectAuthListItemBodyClass',
    'kcSelectAuthListItemClass',
    'kcSelectAuthListItemDescriptionClass',
    'kcSelectAuthListItemFillClass',
    'kcSelectAuthListItemHeadingClass',
    'kcSelectAuthListItemIconClass',
    'kcSelectAuthListItemSubtitleClass',
    'kcSelectAuthListItemWrapperClass',
]

# The expected class map from the brief
EXPECTED_CLASSES = {
    'stylesCommon': '',
    'styles': 'css/portcullis-tokens.css css/portcullis-base.css fonts/portcullis-fonts.css css/portcullis.css',
    'darkMode': 'false',
    'kcButtonClass': 'pc-btn',
    'kcButtonPrimaryClass': 'pc-btn pc-btn--primary',
    'kcButtonSecondaryClass': 'pc-btn',
    'kcButtonDefaultClass': 'pc-btn',
    'kcButtonBlockClass': 'pc-btn--block',
    'kcFormGroupClass': 'pc-field',
    'kcLabelClass': 'pc-label',
    'kcInputClass': 'pc-input',
    'kcInputErrorMessageClass': 'pc-ferr',
    'kcInputHelperTextClass': 'pc-hint',
    'kcFormClass': '',
    'kcAlertClass': 'pc-alert',
}


class TestKeycloakTheme(unittest.TestCase):
    """Test the Keycloak login theme properties."""

    def setUp(self):
        """Find the theme.properties file."""
        repo_root = Path(__file__).parent.parent
        self.theme_props = repo_root / 'keycloak' / 'themes' / 'portcullis' / 'login' / 'theme.properties'
        self.assertTrue(self.theme_props.exists(), f'theme.properties not found at {self.theme_props}')

        # Parse theme.properties
        self.props = {}
        with open(self.theme_props, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' in line:
                    key, value = line.split('=', 1)
                    self.props[key] = value

    def test_no_patternfly_values(self):
        """No value in theme.properties contains 'pf-', and stylesCommon is present and empty."""
        # Check no pf- values
        for key, value in self.props.items():
            self.assertNotIn('pf-', value, f'{key} contains pf- value: {value}')

        # Check stylesCommon is present and empty
        self.assertIn('stylesCommon', self.props, 'stylesCommon not found')
        self.assertEqual(self.props['stylesCommon'], '', f'stylesCommon should be empty, got: {self.props["stylesCommon"]}')

    def test_styles_are_the_shared_sheets(self):
        """styles is exactly the four paths, and each file exists."""
        expected_styles = 'css/portcullis-tokens.css css/portcullis-base.css fonts/portcullis-fonts.css css/portcullis.css'
        self.assertIn('styles', self.props, 'styles not found')
        self.assertEqual(self.props['styles'], expected_styles, f'styles mismatch')

        # Check each file exists
        repo_root = Path(__file__).parent.parent
        theme_resources = repo_root / 'keycloak' / 'themes' / 'portcullis' / 'login' / 'resources'

        for path in expected_styles.split():
            full_path = theme_resources / path
            self.assertTrue(full_path.exists(), f'File not found: {full_path}')

    def test_class_map(self):
        """Each key from EXPECTED_CLASSES has its expected value."""
        for key, expected_value in EXPECTED_CLASSES.items():
            self.assertIn(key, self.props, f'{key} not found in theme.properties')
            self.assertEqual(self.props[key], expected_value, f'{key} mismatch')

    def test_every_parent_class_key_covered(self):
        """Every keycloak.v2 26.8.1 kc*Class key with pf- value is present."""
        for key in PARENT_PF_KEYS:
            self.assertIn(key, self.props, f'{key} from parent theme not covered')

    def test_parent_non_class_pf_keys_covered(self):
        """keycloak.v2 26.8.1's other keys with a pf-/Font Awesome value that a page renders are remapped."""
        for key in PARENT_PF_OTHER_KEYS:
            self.assertIn(key, self.props, f'{key} from parent theme not covered')
            self.assertNotRegex(self.props[key], r'(^|\s)(pf-|fa-|fas?(\s|$)|login-pf)', key)


LOGIN = Path(__file__).parent.parent / 'keycloak' / 'themes' / 'portcullis' / 'login'
FIXTURE = Path(__file__).parent / 'fixtures' / 'keycloak-v2-26.8.1' / 'template.ftl'
PASSWORD_COMMONS = Path(__file__).parent / 'fixtures' / 'keycloak-v2-26.8.1' / 'password-commons.ftl'
SYNC_HEADER = '<#-- Copy of Keycloak 26.8.1 themes/keycloak.v2/login/'

# keycloak.v2 26.8.1 theme.properties keys not named kc*Class whose values are PF / Font Awesome
# classes, rendered by the stock templates the realm reaches (password-commons, qr-code,
# webauthn-authenticate, the password toggle) or by stock macros
PARENT_PF_OTHER_KEYS = [
    'kcHtmlClass', 'kcLogin', 'kcLoginContainer', 'kcLoginMain', 'kcLoginMainHeader',
    'kcLoginMainFooter', 'kcLoginMainFooterBand', 'kcLoginMainFooterBandItem',
    'kcLoginMainFooterHelperText', 'kcLoginMainTitle', 'kcLoginMainHeaderUtilities',
    'kcLoginMainBody', 'kcLoginFooterBand', 'kcLoginFooterBandItem', 'kcInputGroup', 'kcFill',
    'kcError', 'kcFormControlToggleIcon', 'kcFormPasswordVisibilityIconShow',
    'kcFormPasswordVisibilityIconHide', 'kcInputErrorIconClass', 'kcFeedbackErrorIcon',
    'kcFeedbackWarningIcon', 'kcFeedbackSuccessIcon', 'kcFeedbackInfoIcon', 'kcResetFlowIcon',
    'kcCommonLogoIdP', 'kcFormSocialAccountGridItem', 'kcRecoveryCodesWarning', 'kcLoginQrCode',
    'kcLoginQrCodeTitle', 'kcWebAuthnDefaultIcon', 'kcSelectAuthListItemArrowIconClass',
    'kcLoginOTPListItemIconClass', 'kcCopyIconClass', 'kcCheckIconClass', 'kcAngleRightIconClass',
    'kcAngleDownIconClass',
]


def ftl_files():
    return sorted(LOGIN.glob('*.ftl'))


def read(path):
    return Path(path).read_text(encoding='utf-8')


class TestKeycloakTemplates(unittest.TestCase):
    """The layout and macro overrides (plan 10b Task 3)."""

    def test_overrides_carry_the_sync_header(self):
        names = {p.name for p in ftl_files()}
        for want in ('template.ftl', 'field.ftl', 'buttons.ftl', 'login-page-expired.ftl', 'login-idp-link-confirm-override.ftl'):
            self.assertIn(want, names)
        for p in ftl_files():
            with self.subTest(file=p.name):
                content = read(p)
                # Accept headers from either keycloak.v2 or base parent themes
                v2_header = SYNC_HEADER + p.name
                base_header = '<#-- Copy of Keycloak 26.8.1 themes/base/login/' + p.name
                self.assertTrue(content.startswith(v2_header) or content.startswith(base_header),
                               f'{p.name} header must be from keycloak.v2 or base')

    def test_template_keeps_its_contract(self):
        t = read(LOGIN / 'template.ftl')
        self.assertIn('<#macro registrationLayout bodyClass="" displayInfo=false displayMessage=true displayRequiredFields=false>', t)
        nested = [m for m in t.split('<#nested "')[1:]]
        self.assertEqual(sorted(n.split('"')[0] for n in nested),
                         ['form', 'header', 'info', 'show-username', 'show-username', 'socialProviders'])
        for want in ('properties.scripts', 'id="kc-attempted-username"', 'id="reset-login"',
                     'id="kc-select-try-another-way-form"', 'name="tryAnotherWay"', 'id="try-another-way"',
                     'id="kc-page-title"', 'id="kc-content-wrapper"', 'id="kc-header-wrapper"', '<@pcb.banner/>',
                     'data-page-id="login-${pageId}"', 'auth.showUsername()', 'auth.showTryAnotherWayLink()',
                     'realm.internationalizationEnabled', 'displayRequiredFields', 'authChecker.js',
                     'passwordVisibility.js', 'checkAuthSession', 'startSessionPolling'):
            with self.subTest(want=want):
                self.assertIn(want, t)

    def test_banner_first_and_flag_before_nested(self):
        t = read(LOGIN / 'template.ftl')
        self.assertIn('<#import "portcullis-banner.ftl" as pcb>', t)
        body = t.index('<body ')
        banner = t.index('<@pcb.banner/>')
        flag = t.index('<#global portcullisBannerShown = impersonation??>')
        self.assertLess(body, banner)
        self.assertLess(banner, flag)
        self.assertLess(flag, t.index('<#nested'))
        # Nothing but the two art divs between <body> and the banner
        between = t[t.index('>', body) + 1:banner]
        self.assertEqual(between.count('<div'), 2, between)
        self.assertIn('class="pc-arch"', between)
        self.assertIn('pc-gate', between)
        self.assertLess(banner, t.index('id="kc-container"'))

    def test_inline_mark(self):
        t = read(LOGIN / 'template.ftl')
        self.assertIn('class="pc-mark-arch"', t)
        self.assertIn('class="pc-mark-bars"', t)
        self.assertIn('M2 30V16a14 14 0 0 1 28 0v14h-3V16a11 11 0 0 0-22 0v14z', t)

    def test_no_patternfly_in_overrides(self):
        for p in ftl_files():
            with self.subTest(file=p.name):
                self.assertNotIn('pf-', read(p))

    def test_no_inline_style_or_script(self):
        for p in ftl_files():
            with self.subTest(file=p.name):
                s = read(p)
                self.assertNotIn('style=', s)
                self.assertNotIn('<style', s)
        self.assertEqual(read(LOGIN / 'template.ftl').count('<script'), read(FIXTURE).count('<script'))
        for name in ('field.ftl', 'buttons.ftl', 'select-authenticator.ftl', 'login-otp.ftl', 'login-config-totp.ftl'):
            with self.subTest(file=name):
                self.assertNotIn('<script', read(LOGIN / name))
                self.assertNotIn('onclick=', read(LOGIN / name))

    def test_macros_keep_their_signatures(self):
        f = read(LOGIN / 'field.ftl')
        for want in ('<#macro group name label error="" required=false>',
                     '<#macro errorIcon error="">',
                     '<#macro input name label value="" required=false autocomplete="off" fieldName=name error=messagesPerField.get(fieldName) autofocus=false>',
                     '<#macro password name label value="" required=false forgotPassword=false fieldName=name error=messagesPerField.get(fieldName) autocomplete="off" autofocus=false>',
                     '<#macro clipboard name label ariaLabel=label value="" readonly=true>',
                     '<#macro checkbox name label value=false required=false>',
                     'data-password-toggle', 'aria-controls="${name}"', 'id="input-error-${name}"',
                     'aria-invalid="<#if error?has_content>true</#if>"', 'autocomplete="${autocomplete}"',
                     '<#if autofocus>autofocus</#if>', 'class="pc-pw"'):
            with self.subTest(want=want):
                self.assertIn(want, f)
        b = read(LOGIN / 'buttons.ftl')
        for want in ('<#macro actionGroup horizontal=false>',
                     '<#macro button label id="" name="" type="primary" fullWidth=true class=[] extra...>',
                     '<#macro buttonLink href label id="" class=["kcButtonSecondaryClass", "kcButtonBlockClass"]>',
                     '<#macro loginButton>', 'id="kc-login" name="login" label="doLogIn"'):
            with self.subTest(want=want):
                self.assertIn(want, b)

    def test_select_authenticator_and_otp_as_drawn(self):
        s = read(LOGIN / 'select-authenticator.ftl')
        for want in ('id="kc-select-credential-form"', 'action="${url.loginAction}"', 'class="pc-options"',
                     'class="pc-option"', 'name="authenticationExecution"', 'value="${authenticationSelection.authExecId}"'):
            with self.subTest(want=want):
                self.assertIn(want, s)
        o = read(LOGIN / 'login-otp.ftl')
        for want in ('id="kc-otp-login-form"', 'class="pc-choices"', 'class="pc-choice"', 'type="radio"',
                     'name="selectedCredentialId"', 'id="kc-otp-credential-${otpCredential?index}"',
                     'id="selectedCredentialId"', '@field.input name="otp"', '@buttons.loginButton'):
            with self.subTest(want=want):
                self.assertIn(want, o)

    def test_input_defaults_kept(self):
        """The overrides keep the stock input defaults (keycloak.v2 26.8.1): the
        setup page's "sign out other devices" box is password-commons' own
        macro on an add (field.checkbox value=false: unchecked, as stock) and
        that macro's markup with value=true on a replace (the extension's
        portcullisTotpReplace; fixture password-commons.ftl), field.ftl's
        macros keep checked / readonly / autofocus / autocomplete /
        aria-invalid / inputmode, the code inputs required + one-time-code."""
        totp = read(LOGIN / 'login-config-totp.ftl')
        for want in ('<#import "password-commons.ftl" as passwordCommons>', '<@passwordCommons.logoutOtherSessions/>',
                     'type="text" required id="totp" name="totp" autocomplete="one-time-code"', 'inputmode="numeric"',
                     'id="userLabel" name="userLabel" autocomplete="off"',
                     '<input type="hidden" id="totpSecret" name="totpSecret" value="${totp.totpSecret}" />',
                     '<#if mode??><input type="hidden" id="mode" name="mode" value="${mode}"/></#if>'):
            with self.subTest(want=want):
                self.assertIn(want, totp)
        # "Sign out other sessions": an add (no portcullisTotpReplace) is the stock macro, unticked;
        # a replace is the macro's own markup with value=true (the user ruling of 2026-12-24).
        self.assertEqual(totp.count('name="logout-sessions"'), 1)
        self.assertEqual(totp.count('<@passwordCommons.logoutOtherSessions/>'), 1)
        m = re.search(r'<#if portcullisTotpReplace!false>(.*?)<#else>\s*<@passwordCommons\.logoutOtherSessions/>\s*</#if>',
                      totp, re.S)
        self.assertIsNotNone(m, 'the replace branch first, the stock macro in the else')
        replace = re.sub(r'<#--.*?-->', '', m.group(1), flags=re.S)
        stock = re.search(r'<#macro logoutOtherSessions>(.*?)</#macro>', read(PASSWORD_COMMONS), re.S).group(1)
        self.assertIn('value=false', stock)
        self.assertEqual(' '.join(replace.split()), ' '.join(stock.replace('value=false', 'value=true').split()),
                         'the replace branch is password-commons markup with the box ticked')
        field = read(LOGIN / 'field.ftl')
        for want in ('<#macro checkbox name label value=false required=false>', '<#if value>checked</#if>',
                     '<#if readonly>readonly</#if>', 'autocomplete="${autocomplete}" <#if autofocus>autofocus</#if>',
                     '<#if autocomplete == "one-time-code">inputmode="numeric"</#if>',
                     'aria-invalid="<#if error?has_content>true</#if>"',
                     'autocomplete="off" fieldName=name error=messagesPerField.get(fieldName) autofocus=false>'):
            with self.subTest(want=want):
                self.assertIn(want, field)
        otp = read(LOGIN / 'login-otp.ftl')
        self.assertIn('@field.input name="otp" label=msg("loginOtpOneTime") autocomplete="one-time-code" '
                      'fieldName="totp" autofocus=true', otp)
        self.assertIn('<@buttons.button id="kc-login" name="login" label="doLogIn" />', read(LOGIN / 'buttons.ftl'))

    def test_page_expired_as_drawn(self):
        """Page expired templates: message keys are link text, not prose + "click here"."""
        expired = read(LOGIN / 'login-page-expired.ftl')
        for want in ('id="loginRestartLink"', 'id="loginContinueLink"', 'href="${url.loginRestartFlowUrl}"',
                     'href="${url.loginAction}"', '${msg("pageExpiredMsg1")}', '${msg("pageExpiredMsg2")}',
                     '${msg("portcullisPageExpiredLead")}', 'class="pc-actions"'):
            with self.subTest(want=want):
                self.assertIn(want, expired)
        self.assertNotIn('doClickHere', expired)
        self.assertNotIn('pf-', expired)
        self.assertNotIn('style=', expired)
        self.assertNotIn('<script', expired)

        idp = read(LOGIN / 'login-idp-link-confirm-override.ftl')
        for want in ('id="loginRestartLink"', 'href="${url.loginRestartFlowUrl}"', '${msg("pageExpiredMsg1")}'):
            with self.subTest(want=want):
                self.assertIn(want, idp)
        self.assertNotIn('doClickHere', idp)
        self.assertNotIn('pf-', idp)
        self.assertNotIn('style=', idp)
        self.assertNotIn('<script', idp)


class TestKeycloakCss(unittest.TestCase):
    def setUp(self):
        self.css = read(LOGIN / 'resources' / 'css' / 'portcullis.css')

    def test_css_has_no_external_urls(self):
        import re
        for m in re.finditer(r'url\(\s*["\']?([^"\')]*)', self.css):
            self.assertTrue(m.group(1).startswith('data:'), m.group(0))
        self.assertNotIn('@import', self.css)
        self.assertNotIn('@font-face', self.css)

    def test_gate_on_the_divs(self):
        for want in ('@keyframes pc-gate-drop', '@keyframes pc-gate-rise',
                     '.pc-gate{animation:pc-gate-drop 460ms .15s both}',
                     '.pc-gate-still #keycloak-bg:not([data-page-id="login-portcullis-let-through"]) .pc-gate',
                     '#keycloak-bg:not([data-page-id="login-portcullis-let-through"]):has(.pc-alert--danger, #input-error, .kc-feedback-text) .pc-gate',
                     '#keycloak-bg[data-page-id="login-portcullis-let-through"] .pc-gate{background-position-y:calc(-38 * var(--pc-u));animation:pc-gate-rise 560ms cubic-bezier(.2,.7,.3,1) .08s both}',
                     '@media (prefers-reduced-motion:reduce)',
                     '#keycloak-bg[data-page-id="login-portcullis-let-through"] .pc-gate{animation:none;background-position-y:calc(-4 * var(--pc-u))}',
                     '96.09%{background-position-y:calc(-3.2 * var(--pc-u))'):
            with self.subTest(want=want):
                self.assertIn(want, self.css)
        self.assertNotIn('#keycloak-bg::before', self.css)
        self.assertNotIn('#keycloak-bg::after', self.css)

    def test_brandline_off_the_art(self):
        # Wide screens: the brand line sits in the band above the arch's
        # crown, where neither the stone nor the moving bars ever reach.
        for want in ('--pc-band:calc(100vh - 32 * var(--pc-u))',
                     '@media (min-width:641px) and (min-height:560px)'):
            with self.subTest(want=want):
                self.assertIn(want, self.css)


class TestKeycloakMessages(unittest.TestCase):
    """Message overrides (plan 10b Task 4)."""

    def setUp(self):
        """Find the messages_en.properties file."""
        repo_root = Path(__file__).parent.parent
        self.messages_file = repo_root / 'keycloak' / 'themes' / 'portcullis' / 'login' / 'messages' / 'messages_en.properties'
        self.assertTrue(self.messages_file.exists(), f'messages_en.properties not found at {self.messages_file}')

        # Parse messages_en.properties
        self.messages = {}
        with open(self.messages_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' in line:
                    key, value = line.split('=', 1)
                    self.messages[key] = value

    def test_message_overrides(self):
        """Each key has exactly its value, and no value contains prohibited words."""
        expected = {
            'portcullisPageExpiredLead': 'This sign-in page was open too long.',
            'doLogIn': 'Sign in',
            'loginChooseAuthenticator': 'Select a sign-in method',
            'doTryAnotherWay': 'Try another way',
            'restartLoginTooltip': 'Restart sign-in',
            'webauthn-login-title': 'Sign in with a passkey',
            'webauthn-doAuthenticate': 'Sign in with a passkey',
            'loginTotpTitle': 'Set up an authenticator app',
            'loginTotpStep2': 'Scan this barcode with the app',
            'loginTotpStep3': 'Enter the code the app shows',
            'errorTitle': 'Something went wrong',
            'pageExpiredTitle': 'This page has expired',
            'pageExpiredMsg1': 'Restart sign-in',
            'pageExpiredMsg2': 'Continue',
            'logoutConfirmTitle': 'Sign out',
            'doLogout': 'Sign out',
            'backToApplication': 'Back to the app',
            'webauthn-registration-title': 'Register a passkey',
        }

        # Check each expected key has its exact value
        for key, expected_value in expected.items():
            self.assertIn(key, self.messages, f'{key} not found in messages_en.properties')
            self.assertEqual(self.messages[key], expected_value, f'{key} value mismatch')

        # Check no value contains prohibited words (keys may contain them)
        prohibited = ['log in', 'Log in', 'login', 'Login']
        for key, value in self.messages.items():
            for word in prohibited:
                self.assertNotIn(word, value, f'{key} value contains prohibited word "{word}": {value}')


if __name__ == '__main__':
    unittest.main()
