use http::{Request, Response};
use ident_accounts::Core;
use serde::Serialize;

use crate::Shell;
use crate::services::{let_through, shown};

#[derive(Serialize)]
struct ReadyApplications {
    always: &'static str,
    applications: &'static [Ready],
}

/// Each value is from the pages in `sources`. In a text `{address}` is the application's address
/// and `{issuer}` this deployment's, both without a slash at the end.
#[derive(Serialize)]
struct Ready {
    application: Filled,
    scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_claim: Option<Roles>,
    steps: &'static str,
    unknown: &'static [&'static str],
    sources: &'static [&'static str],
    read: &'static str,
    /// Whether somebody has signed in with these settings.
    tried: bool,
}

#[derive(Serialize)]
struct Roles {
    name: &'static str,
    /// The one with the most rights first.
    values: &'static [&'static str],
    /// Whether a person without the claim keeps the role they had.
    kept: bool,
}

#[derive(Serialize)]
struct Filled {
    client_id: &'static str,
    client_name: &'static str,
    redirect_uris: &'static [&'static str],
    post_logout_redirect_uris: &'static [&'static str],
    token_endpoint_auth_method: &'static str,
    id_token_signed_response_alg: &'static str,
    pkce_optional: bool,
    refresh: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<&'static str>,
    backchannel_logout_session_required: bool,
}

const FILLED: Filled = Filled {
    client_id: "",
    client_name: "",
    redirect_uris: &[],
    post_logout_redirect_uris: &[],
    token_endpoint_auth_method: "client_secret_basic",
    id_token_signed_response_alg: "RS256",
    pkce_optional: false,
    refresh: false,
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
};

const ALG: &str = "id_token_signed_response_alg";
const AFTER: &str = "post_logout_redirect_uris";
const USUAL: &str = "openid profile email";
const ALWAYS: &str = "The application's own password login stays open until you turn it off there. Try the sign-in from here first.";

const READY: &[Ready] = &[
    Ready {
        application: Filled {
            client_id: "audiobookshelf",
            client_name: "Audiobookshelf",
            redirect_uris: &[
                "{address}/auth/openid/callback",
                "{address}/auth/openid/mobile-redirect",
                "{address}/audiobookshelf/auth/openid/callback",
                "{address}/audiobookshelf/auth/openid/mobile-redirect",
            ],
            post_logout_redirect_uris: &["{address}/audiobookshelf/login"],
            ..FILLED
        },
        scope: USUAL,
        role_claim: None,
        steps: "Under Settings, Authentication, turn on OpenID Connect Authentication, enter {issuer} as the Issuer URL and let it fill in the rest, then enter the client ID and the secret and choose RS256 as the Signing Algorithm. Choose /audiobookshelf as the Subfolder for Redirect URLs, which is what the page offers. A new person is refused until you turn on Auto Register, or choose Match existing users by. That match gives an existing account, an administrator's too, to whoever has the same username or email address here.",
        unknown: &[],
        sources: &[
            "https://www.audiobookshelf.org/guides/oidc_authentication/",
            "https://github.com/audiobookshelf/audiobookshelf/blob/master/server/auth/OidcAuthStrategy.js",
            "https://github.com/audiobookshelf/audiobookshelf/blob/master/index.js",
            "https://github.com/panva/node-openid-client/blob/v5.x/docs/README.md",
            "https://github.com/audiobookshelf/audiobookshelf/blob/master/server/objects/settings/ServerSettings.js",
            "https://github.com/audiobookshelf/audiobookshelf-client-react/blob/master/src/app/(main)/settings/authentication/authenticationUtils.ts",
            "https://github.com/audiobookshelf/audiobookshelf-client-react/blob/master/src/app/(main)/settings/authentication/OpenIdAuthSettings.tsx",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "forgejo",
            client_name: "Forgejo",
            redirect_uris: &["{address}/user/oauth2/sso/callback"],
            ..FILLED
        },
        scope: USUAL,
        role_claim: None,
        steps: "Add an authentication source of the type OAuth2 with the name sso, which is part of the redirect address, the provider OpenID Connect, the client ID, the secret and {issuer}/.well-known/openid-configuration as the Auto Discovery URL. Enter profile,email as the additional scopes, with the comma. Leave ACCOUNT_LINKING at login: auto gives an existing account to whoever has its username or email address here. At the first sign-in a person is asked to link an account or to make one. The first account of an empty installation becomes its administrator, so make your own first.",
        unknown: &[ALG],
        sources: &[
            "https://forgejo.org/docs/latest/user/oauth2-provider/",
            "https://forgejo.org/docs/latest/admin/config-cheat-sheet/",
            "https://code.forgejo.org/forgejo/forgejo/src/branch/forgejo/routers/web/auth/oauth.go",
            "https://github.com/markbates/goth/blob/master/providers/openidConnect/openidConnect.go",
            "https://github.com/golang/oauth2/blob/master/internal/token.go",
            "https://code.forgejo.org/forgejo/forgejo/src/branch/forgejo/routers/web/auth/auth.go",
            "https://code.forgejo.org/forgejo/forgejo/src/branch/forgejo/routers/web/admin/auths.go",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "gitea",
            client_name: "Gitea",
            redirect_uris: &["{address}/user/oauth2/sso/callback"],
            post_logout_redirect_uris: &["{address}/"],
            pkce_optional: true,
            ..FILLED
        },
        scope: USUAL,
        role_claim: None,
        steps: "Add an authentication source of the type OAuth2 with the name sso, which is part of the redirect address, the provider OpenID Connect, the client ID, the secret and {issuer}/.well-known/openid-configuration as the Auto Discovery URL. Enter profile,email as the additional scopes, with the comma. Leave ACCOUNT_LINKING at login: auto gives an existing account to whoever has its username or email address here. At the first sign-in a person is asked to link an account or to make one. The first account of an empty installation becomes its administrator, so make your own first.",
        unknown: &[ALG],
        sources: &[
            "https://docs.gitea.com/usage/authentication",
            "https://github.com/go-gitea/gitea/blob/main/routers/web/auth/oauth.go",
            "https://github.com/go-gitea/gitea/blob/main/services/auth/source/oauth2/source_callout.go",
            "https://github.com/go-gitea/gitea/blob/main/modules/httplib/server_request.go",
            "https://github.com/markbates/goth/blob/master/providers/openidConnect/openidConnect.go",
            "https://github.com/golang/oauth2/blob/master/internal/token.go",
            "https://github.com/go-gitea/gitea/blob/main/routers/web/auth/auth.go",
            "https://github.com/go-gitea/gitea/blob/main/routers/web/admin/auths.go",
            "https://github.com/go-gitea/gitea/blob/main/custom/conf/app.example.ini",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "grafana",
            client_name: "Grafana",
            redirect_uris: &["{address}/login/generic_oauth"],
            ..FILLED
        },
        scope: USUAL,
        role_claim: Some(Roles {
            name: "role",
            values: &["Admin", "Editor", "Viewer"],
            kept: false,
        }),
        steps: "Set root_url to {address}/, and in [auth.generic_oauth] set enabled, client_id, client_secret, scopes = openid profile email, auth_url = {issuer}/authorize, token_url = {issuer}/token, api_url = {issuer}/userinfo, use_pkce = true and auth_style = InHeader. If you give roles here, set role_attribute_path = role as well: a person without one becomes a Viewer. If you give none, set skip_org_role_sync = true, or each sign-in makes everybody a Viewer again, also those you promoted there. Leave oauth_allow_insecure_email_lookup off.",
        unknown: &[AFTER],
        sources: &[
            "https://github.com/grafana/grafana/blob/main/docs/sources/setup-grafana/configure-access/configure-authentication/generic-oauth/index.md",
            "https://github.com/grafana/grafana/blob/main/docs/sources/setup-grafana/configure-access/configure-authentication/_index.md",
            "https://github.com/grafana/grafana/blob/main/pkg/login/social/connectors/org_role_mapper.go",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "immich",
            client_name: "Immich",
            redirect_uris: &[
                "{address}/auth/login",
                "{address}/user-settings",
                "{address}/api/oauth/mobile-redirect",
            ],
            backchannel_logout_uri: Some("{address}/api/oauth/backchannel-logout"),
            ..FILLED
        },
        scope: USUAL,
        role_claim: Some(Roles {
            name: "immich_role",
            values: &["admin", "user"],
            kept: true,
        }),
        steps: "Under Administration, Settings, OAuth, enter {issuer} as the Issuer URL, the client ID and the secret, and choose client_secret_basic as the Token Endpoint Auth Method. For the mobile app turn on the Mobile Redirect URI Override with {address}/api/oauth/mobile-redirect. An existing account, an administrator's too, goes to whoever signs in with its email address, confirmed or not. If you give roles here, give everybody one, user as well: a person without a role keeps the old one, so a former administrator stays administrator.",
        unknown: &[],
        sources: &[
            "https://github.com/immich-app/immich/blob/main/docs/docs/administration/oauth.md",
            "https://github.com/immich-app/immich/blob/main/docs/docs/install/config-file.md",
            "https://github.com/immich-app/immich/blob/main/server/src/repositories/oauth.repository.ts",
            "https://github.com/immich-app/immich/blob/main/server/src/services/auth.service.ts",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "mealie",
            client_name: "Mealie",
            redirect_uris: &["{address}/login"],
            post_logout_redirect_uris: &["{address}/login"],
            ..FILLED
        },
        scope: USUAL,
        role_claim: None,
        steps: "Set BASE_URL={address}, OIDC_AUTH_ENABLED=true, OIDC_CONFIGURATION_URL={issuer}/.well-known/openid-configuration, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET, and OIDC_SIGNOUT_ENABLED=true to sign out here as well. It lets in nobody whose email address is not confirmed. It finds a person by the email address at every sign-in: an existing account with that address becomes theirs, and a person whose address changes here loses the account there.",
        unknown: &[ALG],
        sources: &[
            "https://github.com/mealie-recipes/mealie/blob/mealie-next/docs/docs/documentation/getting-started/authentication/oidc-v2.md",
            "https://github.com/mealie-recipes/mealie/blob/mealie-next/docs/docs/documentation/getting-started/installation/backend-config.md",
            "https://github.com/mealie-recipes/mealie/blob/mealie-next/mealie/routes/auth/auth.py",
            "https://github.com/authlib/authlib/blob/main/authlib/oauth2/client.py",
            "https://github.com/mealie-recipes/mealie/blob/mealie-next/mealie/core/security/providers/openid_provider.py",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "miniflux",
            client_name: "Miniflux",
            redirect_uris: &["{address}/oauth2/oidc/callback"],
            ..FILLED
        },
        scope: USUAL,
        role_claim: None,
        steps: "Set OAUTH2_PROVIDER=oidc, OAUTH2_CLIENT_ID, OAUTH2_CLIENT_SECRET, OAUTH2_REDIRECT_URL={address}/oauth2/oidc/callback and OAUTH2_OIDC_DISCOVERY_ENDPOINT={issuer}. Set OAUTH2_USER_CREATION=1 to have accounts made at the first sign-in. A person who has an account there signs in to it first and links it in the settings: a sign-in from here with the same username is refused.",
        unknown: &[ALG, AFTER],
        sources: &[
            "https://miniflux.app/docs/howto.html",
            "https://github.com/miniflux/v2/blob/main/internal/oauth2/oidc.go",
            "https://github.com/miniflux/v2/blob/main/internal/oauth2/authorization.go",
            "https://github.com/golang/oauth2/blob/master/internal/token.go",
            "https://github.com/miniflux/v2/blob/main/internal/ui/oauth2_callback.go",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "nextcloud",
            client_name: "Nextcloud",
            redirect_uris: &[
                "{address}/apps/user_oidc/code",
                "{address}/index.php/apps/user_oidc/code",
            ],
            post_logout_redirect_uris: &["{address}/"],
            backchannel_logout_uri: Some(
                "{address}/index.php/apps/user_oidc/backchannel-logout/sso",
            ),
            backchannel_logout_session_required: true,
            ..FILLED
        },
        scope: USUAL,
        role_claim: None,
        steps: "Install Nextcloud's own app OpenID Connect user backend (user_oidc), and in its settings add a provider with the identifier sso, which is part of the logout address, the client ID, the secret and {issuer}/.well-known/openid-configuration as the discovery endpoint. Leave Use unique user ID on: without it a person gets the account whose user ID is the same.",
        unknown: &[],
        sources: &[
            "https://github.com/nextcloud/user_oidc/blob/main/README.md",
            "https://github.com/nextcloud/user_oidc/blob/main/appinfo/routes.php",
            "https://github.com/nextcloud/user_oidc/blob/main/lib/Controller/LoginController.php",
            "https://github.com/nextcloud/user_oidc/blob/main/lib/Service/DiscoveryService.php",
            "https://github.com/nextcloud/user_oidc/blob/main/lib/Command/UpsertProvider.php",
            "https://github.com/nextcloud/server/blob/master/lib/private/URLGenerator.php",
            "https://github.com/nextcloud/user_oidc/blob/main/src/components/SettingsForm.vue",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "open-webui",
            client_name: "Open WebUI",
            redirect_uris: &["{address}/oauth/oidc/callback"],
            post_logout_redirect_uris: &["{address}/"],
            backchannel_logout_uri: Some("{address}/oauth/backchannel-logout"),
            ..FILLED
        },
        scope: USUAL,
        role_claim: Some(Roles {
            name: "roles",
            values: &["admin", "user"],
            kept: true,
        }),
        steps: "Set WEBUI_URL={address}, OPENID_REDIRECT_URI={address}/oauth/oidc/callback, OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET, OPENID_PROVIDER_URL={issuer}/.well-known/openid-configuration, OAUTH_CODE_CHALLENGE_METHOD=S256, OAUTH_TOKEN_ENDPOINT_AUTH_METHOD=client_secret_basic, ENABLE_OAUTH_SIGNUP=true, ENABLE_OAUTH_BACKCHANNEL_LOGOUT=true and WEBUI_AUTH_SIGNOUT_REDIRECT_URL={address}/. If you give roles here, set ENABLE_OAUTH_ROLE_MANAGEMENT=true as well, and give everybody one, user as well: a person without a role keeps the old one, so a former administrator stays administrator. If you give none, a new person waits until an administrator lets them in. The first person to sign in to an empty installation becomes its administrator. Leave OAUTH_MERGE_ACCOUNTS_BY_EMAIL off.",
        unknown: &[ALG],
        sources: &[
            "https://docs.openwebui.com/reference/env-configuration/",
            "https://github.com/open-webui/docs/blob/main/docs/features/authentication-access/auth/sso/index.mdx",
            "https://github.com/open-webui/open-webui/blob/main/backend/open_webui/utils/oauth.py",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "paperless-ngx",
            client_name: "Paperless-ngx",
            redirect_uris: &["{address}/accounts/oidc/sso/login/callback/"],
            ..FILLED
        },
        scope: USUAL,
        role_claim: None,
        steps: r#"Set PAPERLESS_APPS=allauth.socialaccount.providers.openid_connect and PAPERLESS_SOCIALACCOUNT_PROVIDERS={"openid_connect":{"OAUTH_PKCE_ENABLED":true,"APPS":[{"provider_id":"sso","name":"Sign in","client_id":"...","secret":"...","settings":{"server_url":"{issuer}","token_auth_method":"client_secret_basic"}}]}} with the client ID and the secret in it. The first account of an empty installation becomes its superuser, so make your own first. PAPERLESS_DISABLE_REGULAR_LOGIN=true leaves the password login of /admin/ and of the API open."#,
        unknown: &[ALG, AFTER],
        sources: &[
            "https://github.com/paperless-ngx/paperless-ngx/blob/main/docs/configuration.md",
            "https://github.com/pennersr/django-allauth/blob/main/docs/socialaccount/providers/openid_connect.rst",
            "https://github.com/pennersr/django-allauth/blob/main/allauth/socialaccount/providers/openid_connect/provider.py",
            "https://github.com/paperless-ngx/paperless-ngx/blob/main/src/paperless/adapter.py",
        ],
        read: "2026-12-28",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "proxmox-ve",
            client_name: "Proxmox VE",
            redirect_uris: &["{address}"],
            ..FILLED
        },
        scope: USUAL,
        role_claim: None,
        steps: "Add a realm of the type OpenID Connect with {issuer} as the Issuer URL, the client ID, the secret as the Client Key and username as the Username Claim. Turn on Autocreate Users or add the people yourself, and give them their permissions there.",
        unknown: &[ALG, AFTER],
        sources: &[
            "https://pve.proxmox.com/pve-docs/chapter-pveum.html",
            "https://git.proxmox.com/?p=pve-access-control.git;a=blob;f=src/PVE/API2/OpenId.pm;hb=HEAD",
            "https://git.proxmox.com/?p=pve-manager.git;a=blob;f=www/manager6/window/LoginWindow.js;hb=HEAD",
            "https://git.proxmox.com/?p=proxmox.git;a=blob;f=proxmox-openid/src/lib.rs;hb=HEAD",
            "https://docs.rs/oauth2/latest/oauth2/enum.AuthType.html",
        ],
        read: "2026-12-27",
        tried: false,
    },
    Ready {
        application: Filled {
            client_id: "vaultwarden",
            client_name: "Vaultwarden",
            redirect_uris: &["{address}/identity/connect/oidc-signin"],
            refresh: true,
            ..FILLED
        },
        scope: "openid profile email offline_access",
        role_claim: None,
        steps: "Set DOMAIN={address}, SIGNUPS_ALLOWED=false, SSO_ENABLED=true, SSO_AUTHORITY={issuer}, SSO_CLIENT_ID, SSO_CLIENT_SECRET and SSO_SCOPES=\"profile email offline_access\". Each person still has a master password, which is not the one here. SIGNUPS_ALLOWED is true unless you set it, and lets anybody make an account. The email address with the master password signs in as well until you set SSO_ONLY=true.",
        unknown: &[AFTER],
        sources: &[
            "https://github.com/dani-garcia/vaultwarden/wiki/Enabling-SSO-support-using-OpenId-Connect",
            "https://github.com/dani-garcia/vaultwarden/blob/main/src/sso_client.rs",
            "https://github.com/dani-garcia/vaultwarden/blob/main/src/sso.rs",
            "https://github.com/dani-garcia/vaultwarden/blob/main/.env.template",
            "https://github.com/dani-garcia/vaultwarden/blob/main/src/api/identity.rs",
        ],
        read: "2026-12-28",
        tried: false,
    },
];

pub(crate) async fn ready<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let table = ReadyApplications {
        always: ALWAYS,
        applications: READY,
    };
    shown(let_through(shell, core, request).await.map(|()| table))
}
