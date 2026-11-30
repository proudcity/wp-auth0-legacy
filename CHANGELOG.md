# Change Log

## 2026.11.30.1336

**Fixed**
- PHP 8.4: `WP_Auth0_Ip_Check::__construct()` declares `$a0_options` as `?WP_Auth0_Options`. The implicitly nullable form logged a deprecation each time the file loaded.
- `WP_Auth0_InitialSetup` declares its `$signup` property, so it no longer logs "Creation of dynamic property" (deprecated since PHP 8.2).

References: https://github.com/proudcity/wp-proudcity/issues/3039

## 2026.11.30.1117

**Changed**
- Removed the Management API fallback from `WP_Auth0_LoginManager::redirect_login()`. Since 2026.11.24.1421 the login profile is built from the ID token claims. A token without `email` and `email_verified` used to fall back to `/api/v2/users/{sub}` with the ID token as the bearer. Prod logged 0 fallback hits in 164 logins from 2026-11-24 to 2026-11-30, so the old dashboard's standalone SSO link is unused. Such a token now records an `init_auth0_userinfo` row with code `no_email_claim` and writes one `error_log` line. Both list the token's claim names only, never values, with newlines flattened. The user sees the friendly "We could not load your account details from Auth0. Please wait a minute and try logging in again." with a 400. The ID token is no longer sent to the Management API at login.
- An Auth0 account with no email, or with an email that isn't marked verified, now always gets that 400. Before, it could log in through the Management API on a site with `requires_verified_email` off (jarrelltx and whitesulphurspringswv), but that call was already being rejected with 401s. All 164 logins in the check window had a verified email.
- The no-`id_token` `/userinfo` branch keeps the 2026.11.12.1133 status and shape checks.

**Tests**
- The Phase 1 response-check tests now run on the `/userinfo` branch. The three fallback tests are replaced by one data-provider test for tokens with no email, with an email but no `email_verified`, or with an empty email. It checks: no `wp_remote_get`, a 400 with the friendly message, a `no_email_claim` row, and no values logged. 39 tests, 312 assertions.

References: https://github.com/proudcity/wp-proudcity/issues/3004

## 2026.11.26.1132

Deployed fleet-wide 2026-11-26 (prod release 2026.11.26.1218).

**Security**
- The `wpauth0_export_users` nonce was never checked on the `admin_action` path because the check tested `null === $user_ids`, and WordPress passes an empty string there. It now checks `! is_array( $user_ids )`; only the Users list bulk action passes an array.
- The Auth0 setup consent return (`admin.php?page=wpa0-setup&callback=1`) trusted a bare `state=social|enterprise`, so a forged link could make an admin's browser store an attacker's Auth0 domain and Management API token. `state` is now `<type>.<nonce>` (`WP_Auth0_InitialSetup_ConnectionProfile::build_consent_url()`), and `WP_Auth0_InitialSetup_Consent::callback()` verifies the nonce before exchanging the code and answers 403 otherwise. The login callback `state` is unchanged.
- Reflected XSS: the `error` request parameter was echoed unescaped in `WP_Auth0_InitialSetup::notify_error()` and `WP_Auth0_Import_Settings::show_error()`; the `REQUEST_URI` was echoed unescaped in the `referer` field of `templates/wp-login-form.php` and in the social share widget's inline JS. All are escaped now.
- `auth0_delete_mfa` reads the Auth0 ID straight from the `auth0_id` user meta and returns an error when the user has none. `WP_Auth0_DBManager::get_auth0_users()` built its `meta_query` wrongly for a list of IDs, so the "export selected users" bulk action and `delete_mfa` never matched the chosen users; it now filters with `include`. Calls without IDs return what they did before.
- `WP_Auth0_Configure_JWTAUTH::setupjwt()` now exits after its redirect.

References: https://github.com/proudcity/wp-proudcity/issues/3037

## 2026.11.26.1123

**Security**
- Every remaining `admin_action_*` and AJAX handler that changed or exposed plugin data had no capability or nonce check, so any logged-in user, a subscriber included, could request `wp-admin/admin.php?action=wpauth0_export_settings` and download every plugin option (client secret and Management API token included), or import settings, toggle Auth0 connections, and so on. Each handler below now requires `current_user_can( 'manage_options' )` (403 through `wp_die()` or `wp_send_json_error()`) and a nonce, and the forms or JS that trigger it send one: `wpauth0_export_settings`, `wpauth0_import_settings`, `wpauth0_configure_jwt`, `wpauth0_callback_step1`, `wpauth0_callback_step3_social`, `a0_initial_setup_set_connection` and `auth0_delete_cache_transient`.
- `auth0_amplificator` (the front-end social share widget) posts as the logged-in visitor with their own social tokens, so it stays open to any logged-in user but now requires a nonce, passed to the script through `auth0_ajax.nonce`.
- The Auth0 consent redirect back to `admin.php?page=wpa0-setup&callback=1` cannot carry a WordPress nonce, so it requires `manage_options` only (previously nothing was checked before the token exchange result was stored in the options).
- `wpauth0_export_users` (the Export Users page and the Users list bulk action) now also requires `manage_options` and a nonce (`wpauth0_export_users`, or the core `bulk-users` nonce for the bulk action).

References: https://github.com/proudcity/wp-proudcity/issues/3037

## 2026.11.26.1120

**Security**
- `wp_ajax_auth0_delete_mfa` and `wp_ajax_auth0_delete_data` (`WP_Auth0_EditProfile`) only checked `is_admin()`, which is always true in admin-ajax, so any logged-in user, a subscriber included, could delete any user's Auth0 MFA enrollment through the Management API or unlink any user's `auth0_id`/`auth0_obj` meta, administrators and staff included. Both handlers now verify a nonce (`auth0_edit_profile`, passed by the profile page JS), require a positive integer `user_id` and require `current_user_can( 'edit_user', $user_id )`, so role plugins that filter `map_meta_cap` protect their users. Failures return a 403 JSON error, and successes now return JSON (`wp_send_json_success()`) so the profile page's `dataType: 'json'` callback runs.
- The other unguarded `admin_action_*` and AJAX handlers are fixed in the next release.

References: https://github.com/proudcity/wp-proudcity/issues/3037

## 2026.11.24.1421

**Changed**
- Auth0 logins no longer call the Management API to load the user's profile. `WP_Auth0_LoginManager::redirect_login()` used `/api/v2/users/{sub}` with the ID token as the bearer, and Auth0 was rejecting it for some users with 401 "Invalid token" (15 failed logins on 12 sites from 2026-11-12 to 2026-11-24, and retrying didn't help). The profile is now built from the ID token's claims, which are already signature-checked (with an `aud` check) at that point: `user_id` is set to `sub`, `sub` is kept, token fields (`aud`, `iss`, `exp`, `iat`, `nbf`, `nonce`, `at_hash`, `azp`, `sid`, `auth_time`) are dropped, and `email_verified` only counts as true for `true`, `"true"`, `1` or `"1"`.
- The code-flow login scope is now `openid profile email` (`WP_Auth0_Lock10_Options::get_lock_options()` and `get_sso_options()`), so the ID token carries `email` and `email_verified`. The implicit-flow scope is unchanged.
- If an ID token has no `email` or `email_verified` claim, for example a login that started before this release or the old dashboard's standalone SSO link, the plugin falls back to the Management API call with the 2026.11.12.1133 checks, and logs `wp-auth0 redirect_login: id_token has no email claim, falling back to Management API` so the fallback can be removed once nothing hits it.
- Users are matched by `sub`, which equals the primary identity. A fleet check on 2026-11-24 found no user whose stored Auth0 ID differs from it. While the `Ol3d` application is not OIDC Conformant, Auth0 puts the full profile in the ID token for `openid profile email` (verified on beta 2026-11-24: `identities`, `user_metadata`, `app_metadata` included), so stored profiles and the profile page are unchanged. If the application is switched to OIDC Conformant, the ID token carries only standard claims: profiles then lose `identities` and the profile page shows the social-login state (no Auth0 password fields, email locked), which is intended since passwords and emails are changed in Auth0, not WordPress. The guards below cover that case.

**Fixed**
- Profiles without `identities` no longer raise PHP warnings: every `identities` loop in `WP_Auth0_EditProfile`, `WP_Auth0_Amplificator` and `WP_Auth0_SocialAmplification_Widget`, the verify-email page connection lookup in `WP_Auth0.php`, and the user lookup in `login_user()` (an empty `identities` array now falls through to the `user_id` lookup). `UsersRepo::create()` no longer warns on a `sub` without `|`.

**Added**
- 13 tests in `tests/RedirectLoginProfileTest.php`, for 39 in total: no Management API call when the ID token has an email, the claims-to-profile mapping, strict `email_verified` handling (including `"false"` and `"0"`), the fallback path (200 and 401), `login_user()` with a profile that has no `identities`, the EditProfile guards, and the code-flow scope. `phpunit.xml` now sets `failOnWarning="true"`.

References: https://github.com/proudcity/wp-proudcity/issues/3004

## 2026.11.12.1133

**Fixed**
- Auth0 logins could fail with the misleading "This account does not have an email associated" error. After the code exchange, `WP_Auth0_LoginManager::redirect_login()` fetches the user profile (Management API `/api/v2/users/{sub}` with the ID token, or `/userinfo`), but it only treated transport errors as failures. A 401/403/429/5xx error body was decoded and passed to `login_user()` as the profile, which has no `email`. Now a non-200 response, or a body that isn't an object with `sub`/`user_id`, fails the login with "We could not load your account details from Auth0. Please wait a minute and try logging in again." (HTTP 400).
- These failures are now logged. An `init_auth0_userinfo` row goes to the Auth0 error log with the HTTP status as the code, and an `error_log()` line includes the status plus Auth0's `x-ratelimit-remaining` / `x-ratelimit-reset` headers, which will confirm or rule out the suspected Management API rate limit. Tokens are never logged. On a 200 without `sub`/`user_id`, only the profile's keys are logged, not its values. Newlines in logged text are flattened so a response body can't forge extra log lines.
- The Auth0 Error Log admin page (`templates/a0-error-log.php`) now escapes every field with `esc_html()`. Rows can hold remote response bodies.

**Added**
- 13 tests in `tests/RedirectLoginProfileTest.php`: 401/403/429/500 on the Management API branch, 429 on the `/userinfo` branch, malformed 200 bodies, rate-limit headers and newline flattening in `error_log`, no PII on the malformed-200 path, and the valid-profile success path on both branches.

References: https://github.com/proudcity/wp-proudcity/issues/3004

## 2026.11.09.1106

**Fixed**
- `/?auth0=implicit` returned HTTP 500 to vulnerability scanners on every tenant (532 in one hour on alvordtx from UT-Dorkbot). `WP_Auth0_LoginManager::implicit_login()` now rejects the request before any token decode when the implicit workflow is off, the method isn't POST, or `token` is missing, empty or not a string. These return 400 and no longer write a row to `auth0_error_log` (a 20-row option, so every scanner hit was a DB write that pushed real errors out). No tenant has the implicit workflow on, so every hit now gets a cheap 400.
- `init_auth0()` passes a response code to `wp_die()`: 400 for login validation failures, 403 for `WP_Auth0_BeforeLoginException`, instead of the default 500.
- The empty `catch ( Exception )` in `init_auth0()` is now `catch ( \Throwable )`: it logs class, message, file and line with `error_log()` and returns a generic 400. Errors that used to be silently swallowed (page rendered as 200) or escape as a fatal (`TypeError` from `token[]=x`) are now handled.
- `implicit_login()` also catches `DomainException` from php-jwt (bad `alg`, missing `kid`), and reads `state` defensively.
- The implicit-workflow check matches `WP_Auth0_Lock10_Options::_get_boolean()`, so the endpoint and the login UI agree on whether implicit is on.
- Escaped `wp_logout_url()` in the BeforeLogin "← Logout" link.

**Added**
- 9 tests in `tests/LoginManagerTest.php` covering GET, junk/empty/array token, implicit on vs off, error-log writes, 403 and the `\Throwable` catch.

References: https://github.com/proudcity/wp-proudcity/issues/3015

## 2026.10.14.1028

**Fixed**
- Removed the silent SSO login handler: `WP_Auth0_LoginManager::auth0_sso_footer()`, the `login_message` filter that called it, and `templates/auth0-sso-handler-lock10.php`. auth0.js 9.0.0's `checkSession` never returns a `code`, so the template's only live branch POSTed an empty `token` to `/?auth0=implicit`, which threw "Wrong number of segments" and a 500 whenever the browser had a live Auth0 session.
- Fixed "Forbidden" on the "← Login" link in `WP_Auth0_LoginManager::init_auth0()` and `templates/verify-email.php` by changing bare `wp_login_url()` to `esc_url( wp_login_url( admin_url() ) )`, so the link carries `redirect_to=` past the tenant `.htaccess` BLOCK_LOGIN rule.
- Escaped the exception message with `esc_html()` in both `init_auth0()` `wp_die` catch blocks, closing a reflected XSS via the `error_description`/`error` query vars.

**Added**
- PHPUnit 11 + Brain Monkey 2.6 test harness (`composer.json`, `phpunit.xml`, `tests/bootstrap.php`, `tests/LoginManagerTest.php`), no prior tests existed for this plugin.

References: https://github.com/proudcity/wp-proudcity/issues/2962

## [3.4.2] (2026-05-06)

**Fixed**
- Suppress front-end SLO `checkSession` script that treated `login_required` from strict-cookie browsers (Safari ITP, Firefox ETP, Chrome incognito, Brave) as a real logout signal, causing healthy authenticated sessions to be logged out on every page refresh (issue [#2150](https://github.com/proudcity/wp-proudcity/issues/2150)).
- Added `is_customize_preview()` guard in `auth0_singlelogout_footer()` to prevent the SLO handler from running inside the Customizer preview iframe, which reproduced the spurious logout 100% of the time.
- Validated and sanitized `redirect_to` in the `logout()` SLO branch using `wp_unslash()`, `esc_url_raw()`, and `wp_validate_redirect()` to close an open-redirect vector on the `?SLO=1` logout path.
- Gutted `templates/auth0-singlelogout-handler.php` to remove unescaped JS echoes; the template is no longer included anywhere.

References: https://github.com/proudcity/wp-proudcity/issues/2150

## [3.4.0](https://github.com/auth0/wp-auth0/tree/3.4.0) (2018-01-08)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.3.2...3.4.0)

**Added**
- Added Lock 11 / Auth0 9.0, Updated SSO, JWT Algorithm Upgrade Fixes [\#350](https://github.com/auth0/wp-auth0/pull/350) ([cocojoe](https://github.com/cocojoe))
- Add RS256 support [\#331](https://github.com/auth0/wp-auth0/pull/331) ([renrizzolo](https://github.com/renrizzolo))

**Fixed**
- Switching wizard admin user creation to use /dbconnections/signup  [\#356](https://github.com/auth0/wp-auth0/pull/356) ([joshcanhelp](https://github.com/joshcanhelp))

## [3.3.2](https://github.com/auth0/wp-auth0/tree/3.3.2) (2017-10-05)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.3.2...3.2.24)

**Added**
- Added translation support for a few user-facing exception messages [\#312](https://github.com/auth0/wp-auth0/pull/312) ([idpaterson](https://github.com/idpaterson))

**Changed**
- Use literal 'wp-auth0' rather than WPA0_LANG constant [\#311](https://github.com/auth0/wp-auth0/pull/311) ([idpaterson](https://github.com/idpaterson))

**Fixed**
- Properly handle auto login configuration + custom parse url hash in login page ([glena](https://github.com/glena))
- Implicit mode in auto login ([glena](https://github.com/glena))

**Notes**
There is a jump in version due to a release issue which required bumping the version a few times. 

## [3.2.24](https://github.com/auth0/wp-auth0/tree/3.2.23) (2017-08-14)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.2.23...3.2.24)

**Changed**
- More generous JWT leeway [\#332](https://github.com/auth0/wp-auth0/pull/332) ([cocojoe](https://github.com/cocojoe))

**Removed**
- Remove client_id/secret validation since it is not allowed anymore [\#334](https://github.com/auth0/wp-auth0/pull/334) ([glena](https://github.com/glena))

## [3.2.23](https://github.com/auth0/wp-auth0/tree/3.2.23) (2017-07-18)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.2.22...3.2.23)

**Changed**
- Update /authorize URL [\#326](https://github.com/auth0/wp-auth0/pull/326) ([cocojoe](https://github.com/cocojoe))

## [3.2.22](https://github.com/auth0/wp-auth0/tree/3.2.22) (2017-06-26)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.2.21...3.2.22)

**Fixed**
- Fixed migration for older plugins that use base64 secret [\#324](https://github.com/auth0/wp-auth0/pull/324) ([cocojoe](https://github.com/cocojoe))

## [3.2.21](https://github.com/auth0/wp-auth0/tree/3.2.21) (2017-06-14)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.2.5...3.2.21)

**Added**
- Improve redirect_login error logging, JWT leeway [\#317](https://github.com/auth0/wp-auth0/pull/317) ([cocojoe](https://github.com/cocojoe))

**Changed**
- Expand internal login error with hint to disable base 64 encoding [\#318](https://github.com/auth0/wp-auth0/pull/318) ([cocojoe](https://github.com/cocojoe))
- Disable base64_encoded by default [\#313](https://github.com/auth0/wp-auth0/pull/313) ([thameera](https://github.com/thameera))

## [3.2.5](https://github.com/auth0/wp-auth0/tree/3.2.5) (2016-09-07)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.2.0...3.2.5)

**Closed issues:**

- Profile data not returned in get\_auth0userinfo\(\) [\#236](https://github.com/auth0/wp-auth0/issues/236)
- Login Only Not Allowed [\#234](https://github.com/auth0/wp-auth0/issues/234)
- Dashboard widget, Uninitialized string offset [\#232](https://github.com/auth0/wp-auth0/issues/232)
- allow toggle to override users avatars [\#231](https://github.com/auth0/wp-auth0/issues/231)
- Lock in register page does not show custom fields [\#229](https://github.com/auth0/wp-auth0/issues/229)
- Wordpress user creation with duplicate emails [\#219](https://github.com/auth0/wp-auth0/issues/219)
- Setup Wizard errors out halfway [\#218](https://github.com/auth0/wp-auth0/issues/218)
- Add compatibility class that can be used to improve integration with 3rd-party plugins  [\#208](https://github.com/auth0/wp-auth0/issues/208)
- Bug - Twitter authentication fails when user's Twitter name has non-ASCII characters [\#207](https://github.com/auth0/wp-auth0/issues/207)
- Callback URL's not working [\#203](https://github.com/auth0/wp-auth0/issues/203)
- Support Lock10 with custom fields [\#195](https://github.com/auth0/wp-auth0/issues/195)
- Broken \(or confusing?\) flow in creating passwordless auth [\#194](https://github.com/auth0/wp-auth0/issues/194)
- Add support button pointing to support.auth0.com [\#178](https://github.com/auth0/wp-auth0/issues/178)
- Disable social logins [\#153](https://github.com/auth0/wp-auth0/issues/153)

**Merged pull requests:**

- 3.2.5 - Lock 10 custom fields + added avatars + bugfixes [\#237](https://github.com/auth0/wp-auth0/pull/237) ([glena](https://github.com/glena))
- fix migration [\#228](https://github.com/auth0/wp-auth0/pull/228) ([glena](https://github.com/glena))
- fix [\#227](https://github.com/auth0/wp-auth0/pull/227) ([glena](https://github.com/glena))
- Fix federated clientid [\#226](https://github.com/auth0/wp-auth0/pull/226) ([glena](https://github.com/glena))
- changed the federated client metadata url to be relative to th ehome … [\#225](https://github.com/auth0/wp-auth0/pull/225) ([glena](https://github.com/glena))

## [3.2.0](https://github.com/auth0/wp-auth0/tree/3.2.0) (2016-08-16)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.1.4...3.2.0)

**Merged pull requests:**

- Lock10 + guardian support [\#224](https://github.com/auth0/wp-auth0/pull/224) ([glena](https://github.com/glena))
- Force logo to https [\#222](https://github.com/auth0/wp-auth0/pull/222) ([lesaff](https://github.com/lesaff))
- added federated SLO [\#221](https://github.com/auth0/wp-auth0/pull/221) ([glena](https://github.com/glena))

## [3.1.4](https://github.com/auth0/wp-auth0/tree/3.1.4) (2016-07-01)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.1.3...3.1.4)

**Closed issues:**

- Lock blank after signup [\#216](https://github.com/auth0/wp-auth0/issues/216)

**Merged pull requests:**

- 3.1.4 [\#220](https://github.com/auth0/wp-auth0/pull/220) ([glena](https://github.com/glena))

## [3.1.3](https://github.com/auth0/wp-auth0/tree/3.1.3) (2016-06-15)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.1.2...3.1.3)

**Merged pull requests:**

- Add auth0\_before\_login hook and exception type [\#215](https://github.com/auth0/wp-auth0/pull/215) ([schamp](https://github.com/schamp))
- Fix some minor spelling issues in README.md [\#205](https://github.com/auth0/wp-auth0/pull/205) ([thameera](https://github.com/thameera))

## [3.1.2](https://github.com/auth0/wp-auth0/tree/3.1.2) (2016-06-13)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/3.1.1...3.1.2)

**Merged pull requests:**

- refactor error handling, fix rules creation with site name, fix SLO [\#214](https://github.com/auth0/wp-auth0/pull/214) ([glena](https://github.com/glena))

## [3.1.1](https://github.com/auth0/wp-auth0/tree/3.1.1) (2016-06-06)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.2.0...3.1.1)

**Merged pull requests:**

- V3 [\#211](https://github.com/auth0/wp-auth0/pull/211) ([glena](https://github.com/glena))

## [2.2.0](https://github.com/auth0/wp-auth0/tree/2.2.0) (2016-05-11)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.11...2.2.0)

**Closed issues:**

- Connection doesn't require username [\#202](https://github.com/auth0/wp-auth0/issues/202)

**Merged pull requests:**

- 2.2.0 [\#206](https://github.com/auth0/wp-auth0/pull/206) ([glena](https://github.com/glena))

## [2.1.11](https://github.com/auth0/wp-auth0/tree/2.1.11) (2016-04-27)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.9...2.1.11)

**Closed issues:**

- auth0 account creation [\#192](https://github.com/auth0/wp-auth0/issues/192)

**Merged pull requests:**

- v2.1.11 [\#198](https://github.com/auth0/wp-auth0/pull/198) ([glena](https://github.com/glena))
- v2.1.10 [\#197](https://github.com/auth0/wp-auth0/pull/197) ([glena](https://github.com/glena))
- Fix WordPress typo in README [\#193](https://github.com/auth0/wp-auth0/pull/193) ([pieterbeulque](https://github.com/pieterbeulque))

## [2.1.9](https://github.com/auth0/wp-auth0/tree/2.1.9) (2016-04-07)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.8...2.1.9)

**Closed issues:**

- Windows Live logo [\#190](https://github.com/auth0/wp-auth0/issues/190)
- Change name of plugin [\#187](https://github.com/auth0/wp-auth0/issues/187)
- Set up process online / offline [\#156](https://github.com/auth0/wp-auth0/issues/156)

**Merged pull requests:**

- 2.1.9 [\#191](https://github.com/auth0/wp-auth0/pull/191) ([glena](https://github.com/glena))

## [2.1.8](https://github.com/auth0/wp-auth0/tree/2.1.8) (2016-04-05)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.7...2.1.8)

**Closed issues:**

- CTA for account creation [\#183](https://github.com/auth0/wp-auth0/issues/183)

**Merged pull requests:**

- fix css issues [\#189](https://github.com/auth0/wp-auth0/pull/189) ([glena](https://github.com/glena))

## [2.1.7](https://github.com/auth0/wp-auth0/tree/2.1.7) (2016-04-05)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.6...2.1.7)

**Closed issues:**

- change error message [\#186](https://github.com/auth0/wp-auth0/issues/186)
- Make WP plugin installation entirely & fully automatic [\#184](https://github.com/auth0/wp-auth0/issues/184)
- Maybe trim CSS on feedback  [\#182](https://github.com/auth0/wp-auth0/issues/182)
- tracking for "powered by..." image [\#180](https://github.com/auth0/wp-auth0/issues/180)
- import-export settings [\#175](https://github.com/auth0/wp-auth0/issues/175)
- help [\#170](https://github.com/auth0/wp-auth0/issues/170)
- Add a help tab [\#168](https://github.com/auth0/wp-auth0/issues/168)

**Merged pull requests:**

- 2.1.7 [\#188](https://github.com/auth0/wp-auth0/pull/188) ([glena](https://github.com/glena))
- Added Scope Resolution to unserialize function call [\#181](https://github.com/auth0/wp-auth0/pull/181) ([caseyjbenko](https://github.com/caseyjbenko))

## [2.1.6](https://github.com/auth0/wp-auth0/tree/2.1.6) (2016-03-23)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.5...2.1.6)

## [2.1.5](https://github.com/auth0/wp-auth0/tree/2.1.5) (2016-03-23)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.4...2.1.5)

**Closed issues:**

- login box [\#177](https://github.com/auth0/wp-auth0/issues/177)
- css login issue [\#176](https://github.com/auth0/wp-auth0/issues/176)
- user export [\#174](https://github.com/auth0/wp-auth0/issues/174)
- auth0 logo on the quick start guide [\#173](https://github.com/auth0/wp-auth0/issues/173)
- online setup popup [\#172](https://github.com/auth0/wp-auth0/issues/172)
- quick start guide screen 1 [\#171](https://github.com/auth0/wp-auth0/issues/171)
- Quick Start Guide [\#169](https://github.com/auth0/wp-auth0/issues/169)
- settings / features / fullcontact [\#167](https://github.com/auth0/wp-auth0/issues/167)
- settings / features / MFA [\#166](https://github.com/auth0/wp-auth0/issues/166)
- settings / features / sso [\#165](https://github.com/auth0/wp-auth0/issues/165)
- Settings / Features / Password policy [\#164](https://github.com/auth0/wp-auth0/issues/164)
- setting text [\#163](https://github.com/auth0/wp-auth0/issues/163)
- title link [\#162](https://github.com/auth0/wp-auth0/issues/162)
- Auth0 settings / basic [\#161](https://github.com/auth0/wp-auth0/issues/161)
- Auth0 settings / Basic [\#160](https://github.com/auth0/wp-auth0/issues/160)
- Auth0 settings page / Basic [\#159](https://github.com/auth0/wp-auth0/issues/159)
- deleting plugin doesn't delete all data [\#158](https://github.com/auth0/wp-auth0/issues/158)
- setup text [\#157](https://github.com/auth0/wp-auth0/issues/157)
- Plugin description text [\#155](https://github.com/auth0/wp-auth0/issues/155)
- New plugin breaks due to callback URL mismatch? [\#146](https://github.com/auth0/wp-auth0/issues/146)

## [2.1.4](https://github.com/auth0/wp-auth0/tree/2.1.4) (2016-03-18)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.3...2.1.4)

**Merged pull requests:**

- 2.1.4 [\#154](https://github.com/auth0/wp-auth0/pull/154) ([glena](https://github.com/glena))

## [2.1.3](https://github.com/auth0/wp-auth0/tree/2.1.3) (2016-03-16)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.2...2.1.3)

**Closed issues:**

- MFA reset [\#149](https://github.com/auth0/wp-auth0/issues/149)
- Site login broken after updating the plugin to version 2 [\#143](https://github.com/auth0/wp-auth0/issues/143)
- Add a way to customize error pages like templates/verify-email.php [\#103](https://github.com/auth0/wp-auth0/issues/103)
- Docs changes [\#94](https://github.com/auth0/wp-auth0/issues/94)

**Merged pull requests:**

- 2.1.2 [\#152](https://github.com/auth0/wp-auth0/pull/152) ([glena](https://github.com/glena))

## [2.1.2](https://github.com/auth0/wp-auth0/tree/2.1.2) (2016-03-15)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.1...2.1.2)

## [2.1.1](https://github.com/auth0/wp-auth0/tree/2.1.1) (2016-03-11)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.1.0...2.1.1)

## [2.1.0](https://github.com/auth0/wp-auth0/tree/2.1.0) (2016-03-08)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/2.0.0...2.1.0)

**Closed issues:**

- sso is loosing `redirect\_to` [\#150](https://github.com/auth0/wp-auth0/issues/150)
- Google Authenticator integration problems [\#148](https://github.com/auth0/wp-auth0/issues/148)
- Zipcode-Income throws an error [\#147](https://github.com/auth0/wp-auth0/issues/147)
- Errors in configuring plugin, with no clear path to fixing them... [\#145](https://github.com/auth0/wp-auth0/issues/145)
- Typo [\#144](https://github.com/auth0/wp-auth0/issues/144)
- Register [\#142](https://github.com/auth0/wp-auth0/issues/142)
- Change password [\#141](https://github.com/auth0/wp-auth0/issues/141)
- word order for App token required scopes very confusing [\#140](https://github.com/auth0/wp-auth0/issues/140)
- Bad Link - Enterprise - Google Apps [\#136](https://github.com/auth0/wp-auth0/issues/136)
- SSO state and lock exception. [\#109](https://github.com/auth0/wp-auth0/issues/109)

**Merged pull requests:**

- V2.1 [\#151](https://github.com/auth0/wp-auth0/pull/151) ([glena](https://github.com/glena))

## [2.0.0](https://github.com/auth0/wp-auth0/tree/2.0.0) (2016-03-01)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/1.3.6...2.0.0)

**Closed issues:**

- check redirections in shortcode and widget [\#139](https://github.com/auth0/wp-auth0/issues/139)
- Social connections  [\#135](https://github.com/auth0/wp-auth0/issues/135)
- Bad Link - Appearance Tab - Remember Last Login [\#134](https://github.com/auth0/wp-auth0/issues/134)
- Bad link - Appearance Tab - Username [\#133](https://github.com/auth0/wp-auth0/issues/133)
- Bad Link - Appearance Tab - Custom JS [\#132](https://github.com/auth0/wp-auth0/issues/132)
- Bad Link - Appearance Tab [\#131](https://github.com/auth0/wp-auth0/issues/131)
- Bad link - Features Tab [\#130](https://github.com/auth0/wp-auth0/issues/130)
- Dashboard Typo [\#129](https://github.com/auth0/wp-auth0/issues/129)
- Implicit Flow Bug [\#128](https://github.com/auth0/wp-auth0/issues/128)
- Users Export [\#127](https://github.com/auth0/wp-auth0/issues/127)
- Advanced Tab - Extra Settings [\#126](https://github.com/auth0/wp-auth0/issues/126)
- Advanced Tab - IP Ranges [\#125](https://github.com/auth0/wp-auth0/issues/125)
- Advanced Tab - Valid Proxy IP [\#124](https://github.com/auth0/wp-auth0/issues/124)
- Advanced Tab - Login Redirection URL [\#123](https://github.com/auth0/wp-auth0/issues/123)
- Advanced Tab - Auth0 implicit flow [\#122](https://github.com/auth0/wp-auth0/issues/122)
- Advanced Tab - User Migration [\#121](https://github.com/auth0/wp-auth0/issues/121)
- Advanced Tab - Social [\#120](https://github.com/auth0/wp-auth0/issues/120)
- Advanced Tab - Link users with same email [\#119](https://github.com/auth0/wp-auth0/issues/119)
- Advanced Tab -  Remember Users Session: [\#118](https://github.com/auth0/wp-auth0/issues/118)
- No Token in Settings [\#117](https://github.com/auth0/wp-auth0/issues/117)
- No Buttons to Activate Social Login when Installing [\#116](https://github.com/auth0/wp-auth0/issues/116)
- Troubleshoting [\#115](https://github.com/auth0/wp-auth0/issues/115)
- Wordpress Auth0 plugin + 3rd party app \(Thinkific\) [\#114](https://github.com/auth0/wp-auth0/issues/114)
- License file needs an update to current version [\#111](https://github.com/auth0/wp-auth0/issues/111)
- Redirect to default domain also from aditional domain for different language [\#110](https://github.com/auth0/wp-auth0/issues/110)
- How do I pass the JWT to firebase from wp-auth0 [\#108](https://github.com/auth0/wp-auth0/issues/108)
- Plugin should check the WP Database when user isnt found in Auth0 Database [\#107](https://github.com/auth0/wp-auth0/issues/107)
- Not redirecting to admin path after SSO login [\#106](https://github.com/auth0/wp-auth0/issues/106)
- Install\_db being called all the time... [\#104](https://github.com/auth0/wp-auth0/issues/104)
- Review design for setup pages [\#102](https://github.com/auth0/wp-auth0/issues/102)
- Refresh of settings page changes view - always opens "Features" [\#101](https://github.com/auth0/wp-auth0/issues/101)
- Add redirect param to auth0 shortcode config [\#92](https://github.com/auth0/wp-auth0/issues/92)
- Show widget in signup mode [\#91](https://github.com/auth0/wp-auth0/issues/91)
- Consent flow TODOs [\#88](https://github.com/auth0/wp-auth0/issues/88)
- enhance the could not create user error [\#12](https://github.com/auth0/wp-auth0/issues/12)

**Merged pull requests:**

- Update LICENSE [\#112](https://github.com/auth0/wp-auth0/pull/112) ([aguerere](https://github.com/aguerere))
- v2.0 [\#86](https://github.com/auth0/wp-auth0/pull/86) ([glena](https://github.com/glena))

## [1.3.6](https://github.com/auth0/wp-auth0/tree/1.3.6) (2015-10-01)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/1.3.1...1.3.6)

**Implemented enhancements:**

- Upgrade to API V2 [\#60](https://github.com/auth0/wp-auth0/issues/60)

**Closed issues:**

- Custom Registration Fields [\#100](https://github.com/auth0/wp-auth0/issues/100)
- Quick setup informational banner confusing [\#99](https://github.com/auth0/wp-auth0/issues/99)
- "This user does not have enough scopes..." error is confusing. [\#98](https://github.com/auth0/wp-auth0/issues/98)
- Remove the "create an application" informational error after setup complete. [\#97](https://github.com/auth0/wp-auth0/issues/97)
- Update wording for quickstart [\#96](https://github.com/auth0/wp-auth0/issues/96)
- Change name of plugin in WP dashboard to "Auth0 for WordPress" [\#95](https://github.com/auth0/wp-auth0/issues/95)
- Doesn't Seem that Lock Config Accepts "dict" parameter [\#93](https://github.com/auth0/wp-auth0/issues/93)
- Update user data on edit profile [\#90](https://github.com/auth0/wp-auth0/issues/90)
- Signup enabled issue with multisite [\#89](https://github.com/auth0/wp-auth0/issues/89)
- Add option to migrate users with custom data [\#85](https://github.com/auth0/wp-auth0/issues/85)
- upcoming [\#84](https://github.com/auth0/wp-auth0/issues/84)
- Auto redirect on preview post pages [\#83](https://github.com/auth0/wp-auth0/issues/83)
- Wordpress tries to auto login even when "Auto Login \(no widget\)" is unchecked [\#80](https://github.com/auth0/wp-auth0/issues/80)
- Support Storing Stripe id in Auth0 [\#77](https://github.com/auth0/wp-auth0/issues/77)
- Allow loading / saving Shipping Addresses used by WooCommerce in Auth0 Profile [\#76](https://github.com/auth0/wp-auth0/issues/76)
- add\_menu\_page/admin\_menu conflicts with other plugins.  [\#37](https://github.com/auth0/wp-auth0/issues/37)
- Session\_start warnings [\#31](https://github.com/auth0/wp-auth0/issues/31)

**Merged pull requests:**

- fix [\#82](https://github.com/auth0/wp-auth0/pull/82) ([glena](https://github.com/glena))
- Added access token to the login action + Merged PR \#79 [\#81](https://github.com/auth0/wp-auth0/pull/81) ([glena](https://github.com/glena))

## [1.3.1](https://github.com/auth0/wp-auth0/tree/1.3.1) (2015-06-10)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/1.3.0...1.3.1)

**Closed issues:**

- Mixed content warning [\#75](https://github.com/auth0/wp-auth0/issues/75)

**Merged pull requests:**

- Fixed Mixed content warning \#75 & added login action for issue \#76 \#77 [\#78](https://github.com/auth0/wp-auth0/pull/78) ([glena](https://github.com/glena))

## [1.3.0](https://github.com/auth0/wp-auth0/tree/1.3.0) (2015-06-01)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/1.2.7...1.3.0)

**Implemented enhancements:**

- Support for SSO [\#64](https://github.com/auth0/wp-auth0/issues/64)

**Merged pull requests:**

- Added SSO features [\#74](https://github.com/auth0/wp-auth0/pull/74) ([glena](https://github.com/glena))

## [1.2.7](https://github.com/auth0/wp-auth0/tree/1.2.7) (2015-05-28)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/1.2.4...1.2.7)

**Closed issues:**

- Add custom js to add custom buttons [\#73](https://github.com/auth0/wp-auth0/issues/73)
- Hardwired redirect url after login [\#71](https://github.com/auth0/wp-auth0/issues/71)
- State shouldn't be required [\#66](https://github.com/auth0/wp-auth0/issues/66)
- Enable new users creation on JWT authentication [\#57](https://github.com/auth0/wp-auth0/issues/57)

**Merged pull requests:**

- fix implicit wf in subdirectories, added custom JS [\#72](https://github.com/auth0/wp-auth0/pull/72) ([glena](https://github.com/glena))
- New jwt auth integration + auto user creation with JWT [\#70](https://github.com/auth0/wp-auth0/pull/70) ([glena](https://github.com/glena))
- Fix array notation [\#69](https://github.com/auth0/wp-auth0/pull/69) ([glena](https://github.com/glena))

## [1.2.4](https://github.com/auth0/wp-auth0/tree/1.2.4) (2015-05-21)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/1.2.3...1.2.4)

**Merged pull requests:**

- Fix error when the state param is not present [\#67](https://github.com/auth0/wp-auth0/pull/67) ([glena](https://github.com/glena))

## [1.2.3](https://github.com/auth0/wp-auth0/tree/1.2.3) (2015-05-19)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/1.2.2...1.2.3)

**Merged pull requests:**

- Fix issue with email verified requirement [\#65](https://github.com/auth0/wp-auth0/pull/65) ([glena](https://github.com/glena))

## [1.2.2](https://github.com/auth0/wp-auth0/tree/1.2.2) (2015-05-19)
[Full Changelog](https://github.com/auth0/wp-auth0/compare/1.2.1...1.2.2)

**Implemented enhancements:**

- Auto Login \(no widget\) Does not work with WooCommerce My Account Login [\#45](https://github.com/auth0/wp-auth0/issues/45)

**Merged pull requests:**

- Added support for WooCommerce + updated info headers [\#63](https://github.com/auth0/wp-auth0/pull/63) ([glena](https://github.com/glena))

## [1.2.1](https://github.com/auth0/wp-auth0/tree/1.2.1) (2015-05-14)
**Implemented enhancements:**

- Auth0 users with different accounts but same username will not be able to log into the site [\#52](https://github.com/auth0/wp-auth0/issues/52)
- Error: Could not create user. The registration process is not available. [\#48](https://github.com/auth0/wp-auth0/issues/48)
- Enhancement: Allow WordPress plugin to work in enterprise environment without internet access [\#42](https://github.com/auth0/wp-auth0/issues/42)
- Support redirecting to arbitrary URLs after login is succesful [\#29](https://github.com/auth0/wp-auth0/issues/29)
- Add link to create Auth0 Account [\#28](https://github.com/auth0/wp-auth0/issues/28)
- Validate settings before saving [\#24](https://github.com/auth0/wp-auth0/issues/24)
- Show WP Auth0 Logs somewhere so that we can easily diagnose problems [\#22](https://github.com/auth0/wp-auth0/issues/22)
- Add option to enter custom CSS [\#21](https://github.com/auth0/wp-auth0/issues/21)
- Make Widget options accessable by the Plugin [\#15](https://github.com/auth0/wp-auth0/issues/15)
- Make the widget showable as Shortcode and Widget [\#14](https://github.com/auth0/wp-auth0/issues/14)

**Fixed bugs:**

- No widget shown in latest release [\#20](https://github.com/auth0/wp-auth0/issues/20)

**Closed issues:**

- SDK Client headers spec compliant [\#61](https://github.com/auth0/wp-auth0/issues/61)
- Make usernames unique if it is already in use [\#58](https://github.com/auth0/wp-auth0/issues/58)
- Check text on "allow signup" option in plugin settings [\#54](https://github.com/auth0/wp-auth0/issues/54)
- Why is Client Secret Needed [\#53](https://github.com/auth0/wp-auth0/issues/53)
- Client Secret Field in Settings should not be remembered by browser [\#44](https://github.com/auth0/wp-auth0/issues/44)
- Demo is down [\#43](https://github.com/auth0/wp-auth0/issues/43)
- wp-login?wle does not work when "Auto Login \(no widget\)" is enabled [\#38](https://github.com/auth0/wp-auth0/issues/38)
- Add fallback URL to log in with WP credentials even after disabling WP login [\#35](https://github.com/auth0/wp-auth0/issues/35)
- Wordpress login no longer works when the "Auto Login \(no widget\)" option is set. [\#34](https://github.com/auth0/wp-auth0/issues/34)
- Shortcode attributes are being ignored [\#33](https://github.com/auth0/wp-auth0/issues/33)
- Update to Lock [\#19](https://github.com/auth0/wp-auth0/issues/19)
- errors not being shown when something fails [\#18](https://github.com/auth0/wp-auth0/issues/18)
- add nice error message when exchange of token returns 401 [\#11](https://github.com/auth0/wp-auth0/issues/11)
- Don't show widget when registrations are not allowed. [\#5](https://github.com/auth0/wp-auth0/issues/5)
- Auto-create users option [\#4](https://github.com/auth0/wp-auth0/issues/4)
- plugin packaging and publish [\#3](https://github.com/auth0/wp-auth0/issues/3)
- after session times out the login widget is shown inside the iframe and after login the site is embedded in the iframe [\#2](https://github.com/auth0/wp-auth0/issues/2)
- lost your password [\#1](https://github.com/auth0/wp-auth0/issues/1)

**Merged pull requests:**

- Updated info headers [\#62](https://github.com/auth0/wp-auth0/pull/62) ([glena](https://github.com/glena))
- Auth WP V1.2 [\#55](https://github.com/auth0/wp-auth0/pull/55) ([glena](https://github.com/glena))
- Security vulnerability fix on login [\#51](https://github.com/auth0/wp-auth0/pull/51) ([glena](https://github.com/glena))
- Add fallback URL to log in with WP credentials even after disabling WP login \#35 [\#36](https://github.com/auth0/wp-auth0/pull/36) ([glena](https://github.com/glena))
- Issues \#24, \#28 & \#29 [\#30](https://github.com/auth0/wp-auth0/pull/30) ([glena](https://github.com/glena))
-  Add option to enter custom CSS \#21 [\#27](https://github.com/auth0/wp-auth0/pull/27) ([glena](https://github.com/glena))
- Issues ready to merge [\#26](https://github.com/auth0/wp-auth0/pull/26) ([glena](https://github.com/glena))
- New popup widget & some small changes [\#23](https://github.com/auth0/wp-auth0/pull/23) ([glena](https://github.com/glena))
- A0 widget [\#16](https://github.com/auth0/wp-auth0/pull/16) ([glena](https://github.com/glena))
- New feature: Add a new config to allow people to access with the standar... [\#13](https://github.com/auth0/wp-auth0/pull/13) ([glena](https://github.com/glena))
- Fix wp submision problems [\#10](https://github.com/auth0/wp-auth0/pull/10) ([hrajchert](https://github.com/hrajchert))
- Added screenshots [\#9](https://github.com/auth0/wp-auth0/pull/9) ([hrajchert](https://github.com/hrajchert))
- Many improvements [\#8](https://github.com/auth0/wp-auth0/pull/8) ([hrajchert](https://github.com/hrajchert))



\* *This Change Log was automatically generated by [github_changelog_generator](https://github.com/skywinder/Github-Changelog-Generator)*
