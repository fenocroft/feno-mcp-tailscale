use std::{
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, ClientBuilder, Method, RequestBuilder, Response, StatusCode, Url};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

const MAX_BODY: usize = 4 * 1024 * 1024;

pub(crate) struct Api {
    client: Client,
    base: Url,
    auth: Auth,
}

pub(crate) enum Auth {
    Key(String),
    OAuth(OAuth),
}

pub(crate) struct OAuth {
    id: String,
    secret: String,
    cached: Mutex<Option<CachedToken>>,
}

struct CachedToken {
    value: String,
    refresh_at: Instant,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    expires_in: u64,
    token_type: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HttpStatus(pub StatusCode);

impl std::fmt::Display for HttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "control API returned HTTP {}", self.0.as_u16())
    }
}

impl std::error::Error for HttpStatus {}

pub(crate) fn endpoint_unavailable(error: &anyhow::Error) -> bool {
    error.downcast_ref::<HttpStatus>().is_some_and(|status| {
        matches!(
            status.0,
            StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED
        )
    })
}

pub(crate) fn client_builder() -> ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
}

impl Api {
    pub(crate) fn new(base: Url, auth: Auth, ca: Option<&Path>) -> Result<Self> {
        let mut builder = client_builder();
        if let Some(path) = ca {
            let pem = std::fs::read(path).context("could not read Headscale CA PEM")?;
            let roots = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|_| anyhow::anyhow!("invalid Headscale CA PEM"))?;
            ensure!(
                !roots.is_empty(),
                "Headscale CA PEM contains no certificates"
            );
            builder = builder.tls_certs_merge(roots);
        }
        Ok(Self {
            client: builder
                .build()
                .context("could not initialize control HTTP client")?,
            base,
            auth,
        })
    }

    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("hierarchical control URL")
            .pop_if_empty()
            .extend(segments);
        url
    }

    async fn request(
        &self,
        method: Method,
        path: &[&str],
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Response> {
        let mut request = self.client.request(method, self.url(path)).query(query);
        if let Some(body) = body {
            request = request.json(body);
        }
        request = request.header(reqwest::header::ACCEPT, "application/json");
        let response = match &self.auth {
            Auth::Key(key) => send(request.bearer_auth(key)).await?,
            Auth::OAuth(oauth) => {
                let token = oauth.token(self, None).await?;
                let retry = request
                    .try_clone()
                    .context("control request cannot be retried")?;
                let response = send(request.bearer_auth(&token)).await?;
                if response.status() == StatusCode::UNAUTHORIZED {
                    let token = oauth.token(self, Some(&token)).await?;
                    send(retry.bearer_auth(token)).await?
                } else {
                    response
                }
            }
        };
        check_status(response)
    }

    pub(crate) async fn get(&self, path: &[&str], query: &[(&str, &str)]) -> Result<Value> {
        let response = self.request(Method::GET, path, query, None).await?;
        read_json(response).await
    }

    pub(crate) async fn write(
        &self,
        method: Method,
        path: &[&str],
        body: Option<Value>,
    ) -> Result<()> {
        self.request(method, path, &[], body.as_ref()).await?;
        Ok(())
    }
}

impl OAuth {
    pub(crate) fn new(id: String, secret: String) -> Self {
        Self {
            id,
            secret,
            cached: Mutex::new(None),
        }
    }

    async fn token(&self, api: &Api, rejected: Option<&str>) -> Result<String> {
        let mut cached = self.cached.lock().await;
        if let Some(token) = &*cached
            && token.refresh_at > Instant::now()
            && rejected != Some(token.value.as_str())
        {
            return Ok(token.value.clone());
        }
        // Including the already elapsed request time keeps the refresh deadline conservative.
        let started = Instant::now();
        let response = send(
            api.client
                .post(api.url(&["oauth", "token"]))
                .basic_auth(&self.id, Some(&self.secret))
                .form(&[("grant_type", "client_credentials")]),
        )
        .await?;
        let value = read_json(check_status(response)?).await?;
        let token: Token = serde_json::from_value(value)
            .map_err(|_| anyhow::anyhow!("invalid OAuth token response"))?;
        ensure!(
            !token.access_token.is_empty()
                && token.token_type.eq_ignore_ascii_case("bearer")
                && token.expires_in > 0,
            "invalid OAuth token response"
        );
        let lifetime = token.expires_in.min(3600);
        let skew = (lifetime / 10).min(30);
        let refresh_at = started + Duration::from_secs(lifetime - skew);
        *cached = Some(CachedToken {
            value: token.access_token.clone(),
            refresh_at,
        });
        Ok(token.access_token)
    }
}

pub(crate) async fn send(request: RequestBuilder) -> Result<Response> {
    // Errors and response bodies can contain credentials or untrusted backend text.
    request.send().await.map_err(|err| {
        if err.is_timeout() {
            anyhow::anyhow!("control request timed out")
        } else {
            anyhow::anyhow!("control request failed")
        }
    })
}

pub(crate) fn check_status(response: Response) -> Result<Response> {
    if !response.status().is_success() {
        bail!(HttpStatus(response.status()));
    }
    Ok(response)
}

pub(crate) async fn read_json(mut response: Response) -> Result<Value> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("control response interrupted"))?
    {
        ensure!(
            bytes.len() + chunk.len() <= MAX_BODY,
            "control response exceeds size limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid control response JSON"))
}
