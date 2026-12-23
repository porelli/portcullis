#!/usr/bin/env python3
"""Test that the Keycloak login theme uses the shared Portcullis classes."""
import os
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


if __name__ == '__main__':
    unittest.main()
